use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tracing::{info, warn};

use crate::auth::{Creds, Me};
use crate::binary::jid::S_WHATSAPP_NET;
use crate::binary::{Content, Node};
use crate::crypto::KeyPair;
use crate::prekeys::{self, INITIAL_PRE_KEY_COUNT, MIN_PRE_KEY_COUNT};
use crate::socket::{Event, Socket, SocketError, SocketHandle};
use crate::store::{Store, StoreError};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const UPLOAD_RETRIES: u32 = 3;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("socket: {0}")]
    Socket(#[from] SocketError),
    #[error("stored key is corrupt: {0}")]
    CorruptKey(#[from] serde_json::Error),
}

#[derive(Debug)]
pub enum ClientEvent {
    Qr(String),
    Paired(Me),
    Connected(Me),
    Node(Node),
}

#[derive(Clone)]
struct Shared {
    creds: Arc<Mutex<Creds>>,
    creds_path: PathBuf,
    store: Store,
    upload_lock: Arc<Mutex<()>>,
}

pub async fn run(session_dir: &Path, version: [u32; 3], events: mpsc::Sender<ClientEvent>) -> Result<(), ClientError> {
    let creds_path = session_dir.join("creds.json");
    let shared = Shared {
        creds: Arc::new(Mutex::new(Creds::load_or_generate(&creds_path).await?)),
        creds_path,
        store: Store::open(&session_dir.join("keys.db")).await?,
        upload_lock: Arc::new(Mutex::new(())),
    };
    let mut backoff = MIN_BACKOFF;
    while !events.is_closed() {
        let snapshot = shared.creds.lock().await.clone();
        let reason = match Socket::connect(&snapshot, version).await {
            Ok((socket, socket_events)) => {
                let (reason, connected) = drive(&shared, socket.handle(), socket_events, &events).await?;
                socket.close();
                if connected {
                    backoff = MIN_BACKOFF;
                }
                reason
            }
            Err(error) => error,
        };
        if reason.is_restart_required() {
            info!("server requested restart");
            continue;
        }
        if !reason.is_transient() {
            return Err(reason.into());
        }
        warn!(%reason, ?backoff, "connection closed, reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    Ok(())
}

async fn drive(
    shared: &Shared,
    socket: SocketHandle,
    mut socket_events: mpsc::Receiver<Event>,
    events: &mpsc::Sender<ClientEvent>,
) -> Result<(SocketError, bool), ClientError> {
    let mut connected = false;
    while let Some(event) = socket_events.recv().await {
        let forwarded = match event {
            Event::Qr(qr) => ClientEvent::Qr(qr),
            Event::Paired(paired) => {
                let mut creds = shared.creds.lock().await;
                creds.me = Some(paired.me.clone());
                creds.account = Some(paired.account);
                creds.platform = paired.platform;
                creds.save(&shared.creds_path).await?;
                info!(jid = %paired.me.id, "paired");
                ClientEvent::Paired(paired.me)
            }
            Event::Connected { lid } => {
                connected = true;
                let me = {
                    let mut creds = shared.creds.lock().await;
                    let changed = creds.me.as_mut().filter(|me| lid.is_some() && me.lid != lid).map(|me| me.lid = lid).is_some();
                    if changed {
                        creds.save(&shared.creds_path).await?;
                    }
                    creds.me.clone()
                };
                tokio::spawn(upload_pre_keys_if_required(shared.clone(), socket.clone()));
                match me {
                    Some(me) => ClientEvent::Connected(me),
                    None => continue,
                }
            }
            Event::Node(node) if node.tag == "notification" => {
                if node.attr("type") == Some("encrypt") && node.attr("from") == Some(S_WHATSAPP_NET) {
                    let count = prekeys::parse_count(&node);
                    if count.is_some_and(|count| count < MIN_PRE_KEY_COUNT) {
                        let (shared, socket) = (shared.clone(), socket.clone());
                        tokio::spawn(async move { log_upload(upload_pre_keys(&shared, &socket, MIN_PRE_KEY_COUNT).await) });
                    }
                }
                let me_id = shared.creds.lock().await.me.as_ref().map(|me| me.id.clone());
                if let Err(error) = socket.send(ack_node(&node, me_id.as_deref())).await {
                    warn!(%error, "failed to ack notification");
                }
                ClientEvent::Node(node)
            }
            Event::Node(node) => ClientEvent::Node(node),
            Event::Closed(reason) => return Ok((reason, connected)),
        };
        if events.send(forwarded).await.is_err() {
            break;
        }
    }
    Ok((SocketError::Closed, connected))
}

async fn upload_pre_keys_if_required(shared: Shared, socket: SocketHandle) {
    let server_count = match socket.query(prekeys::count_query()).await.map(|response| prekeys::parse_count(&response)) {
        Ok(Some(count)) => count,
        Ok(None) => return warn!("pre-key count response has no count"),
        Err(error) => return warn!(%error, "failed to query pre-key count"),
    };
    let count = if server_count == 0 { INITIAL_PRE_KEY_COUNT } else { MIN_PRE_KEY_COUNT };
    let current_id = shared.creds.lock().await.next_pre_key_id.saturating_sub(1);
    let current_missing = match current_id {
        0 => false,
        id => match shared.store.get(prekeys::STORE_KIND, vec![id.to_string()]).await {
            Ok(found) => found.is_empty(),
            Err(error) => return warn!(%error, "failed to read pre-key store"),
        },
    };
    info!(server_count, current_id, current_missing, "pre-key status");
    if server_count <= count || current_missing {
        log_upload(upload_pre_keys(&shared, &socket, count).await);
    }
}

fn log_upload(result: Result<usize, ClientError>) {
    match result {
        Ok(uploaded) => info!(uploaded, "uploaded pre-keys"),
        Err(error) => warn!(%error, "failed to upload pre-keys"),
    }
}

async fn upload_pre_keys(shared: &Shared, socket: &SocketHandle, count: u32) -> Result<usize, ClientError> {
    let _upload = shared.upload_lock.lock().await;
    let node = {
        let mut creds = shared.creds.lock().await;
        let plan = prekeys::plan(&creds, count);
        let new_entries = plan
            .new_keys
            .iter()
            .map(|(id, key_pair)| Ok((id.to_string(), Some(serde_json::to_vec(key_pair)?))))
            .collect::<Result<Vec<_>, serde_json::Error>>()?;
        shared.store.set(prekeys::STORE_KIND, new_entries).await?;
        creds.next_pre_key_id = plan.next_pre_key_id;
        creds.first_unuploaded_pre_key_id = plan.first_unuploaded_pre_key_id;
        creds.save(&shared.creds_path).await?;

        let found = shared.store.get(prekeys::STORE_KIND, plan.upload_range.clone().map(|id| id.to_string()).collect()).await?;
        let mut pre_keys = Vec::with_capacity(found.len());
        for id in plan.upload_range {
            if let Some(bytes) = found.get(&id.to_string()) {
                pre_keys.push((id, serde_json::from_slice::<KeyPair>(bytes)?));
            }
        }
        prekeys::upload_node(&creds, &pre_keys)
    };
    let uploaded = node.child("list").map_or(0, |list| list.children().len());
    let mut attempt = 0;
    loop {
        match socket.query(node.clone()).await {
            Ok(_) => return Ok(uploaded),
            Err(error) if attempt < UPLOAD_RETRIES && error.is_transient() => {
                let delay = MIN_BACKOFF * 2u32.pow(attempt);
                warn!(%error, ?delay, "pre-key upload failed, retrying");
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub fn ack_node(node: &Node, me_id: Option<&str>) -> Node {
    let mut attrs = vec![
        ("id", node.attr("id").unwrap_or_default()),
        ("to", node.attr("from").unwrap_or_default()),
        ("class", node.tag.as_str()),
    ];
    for key in ["participant", "recipient", "type"] {
        if let Some(value) = node.attr(key) {
            attrs.push((key, value));
        }
    }
    if let Some(me_id) = me_id.filter(|_| node.tag == "message") {
        attrs.push(("from", me_id));
    }
    Node::new("ack", &attrs, Content::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_mirrors_baileys_stanza() {
        let notification = Node::new(
            "notification",
            &[("from", "@s.whatsapp.net"), ("type", "encrypt"), ("id", "42"), ("t", "1")],
            Content::None,
        );
        let ack = ack_node(&notification, Some("62812:3@s.whatsapp.net"));
        assert_eq!(ack.tag, "ack");
        assert_eq!(
            ack.attrs,
            [("id", "42"), ("to", "@s.whatsapp.net"), ("class", "notification"), ("type", "encrypt")]
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );

        let message = Node::new("message", &[("from", "1@lid"), ("id", "7"), ("participant", "2@lid")], Content::None);
        assert_eq!(ack_node(&message, Some("62812:3@s.whatsapp.net")).attr("from"), Some("62812:3@s.whatsapp.net"));
    }
}
