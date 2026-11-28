use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("store task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        let path = path.to_owned();
        let connection = tokio::task::spawn_blocking(move || -> Result<Connection, StoreError> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let connection = Connection::open(path)?;
            connection.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE IF NOT EXISTS keys (
                     kind TEXT NOT NULL,
                     id TEXT NOT NULL,
                     value BLOB NOT NULL,
                     PRIMARY KEY (kind, id)
                 ) WITHOUT ROWID;",
            )?;
            Ok(connection)
        })
        .await??;
        Ok(Self { connection: Arc::new(Mutex::new(connection)) })
    }

    pub async fn get(&self, kind: &str, ids: Vec<String>) -> Result<HashMap<String, Vec<u8>>, StoreError> {
        let kind = kind.to_owned();
        self.blocking(move |connection| {
            let mut statement = connection.prepare_cached("SELECT value FROM keys WHERE kind = ?1 AND id = ?2")?;
            let mut found = HashMap::new();
            for id in ids {
                if let Some(value) = statement.query_row(params![kind, id], |row| row.get(0)).optional()? {
                    found.insert(id, value);
                }
            }
            Ok(found)
        })
        .await
    }

    pub async fn list(&self, kind: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let kind = kind.to_owned();
        self.blocking(move |connection| {
            let mut statement = connection.prepare_cached("SELECT id, value FROM keys WHERE kind = ?1")?;
            let rows = statement.query_map(params![kind], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await
    }

    pub async fn set(&self, kind: &str, entries: Vec<(String, Option<Vec<u8>>)>) -> Result<(), StoreError> {
        let kind = kind.to_owned();
        self.blocking(move |connection| {
            let transaction = connection.transaction()?;
            {
                let mut upsert = transaction.prepare_cached("INSERT OR REPLACE INTO keys (kind, id, value) VALUES (?1, ?2, ?3)")?;
                let mut delete = transaction.prepare_cached("DELETE FROM keys WHERE kind = ?1 AND id = ?2")?;
                for (id, value) in entries {
                    match value {
                        Some(value) => upsert.execute(params![kind, id, value])?,
                        None => delete.execute(params![kind, id])?,
                    };
                }
            }
            transaction.commit()?;
            Ok(())
        })
        .await
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let connection = Arc::clone(&self.connection);
        tokio::task::spawn_blocking(move || {
            let mut connection = connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            work(&mut connection)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn set_get_and_delete() {
        let path = std::env::temp_dir().join(format!("irexustyps-store-{}.db", std::process::id()));
        let store = Store::open(&path).await.unwrap();
        store.set("pre-key", vec![("1".into(), Some(vec![1])), ("2".into(), Some(vec![2]))]).await.unwrap();
        store.set("pre-key", vec![("1".into(), None), ("2".into(), Some(vec![3]))]).await.unwrap();
        let found = store.get("pre-key", vec!["1".into(), "2".into(), "3".into()]).await.unwrap();
        assert_eq!(found, HashMap::from([("2".to_owned(), vec![3])]));
        assert!(store.get("session", vec!["2".into()]).await.unwrap().is_empty());
        assert_eq!(store.list("pre-key").await.unwrap(), [("2".to_owned(), vec![3])]);
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
