use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message as _;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::auth::{Creds, Me};
use crate::binary::jid::{self, S_WHATSAPP_NET};
use crate::binary::{Content, Node};
use crate::crypto::{self, KeyPair};
use crate::group::{self, SenderKeyRecord};
use crate::groups;
use crate::pairing;
use crate::pairing_code;
use crate::payload;
use crate::history;
use crate::media::{self, MediaConn, MediaError};
use crate::message::{self, IncomingMessage, MediaExtras, OutgoingMedia};
use crate::prekeys::{self, INITIAL_PRE_KEY_COUNT, MIN_PRE_KEY_COUNT};
use crate::appstate;
use crate::proto::message::AppStateSyncKeyData;
use crate::proto::{ExternalBlobReference, HistorySync, Message, SyncdMutations, SyncdPatch, SyncdSnapshot, SyncdVersion};
use crate::signal::{self, LocalIdentity, PreKeyBundle, SessionRecord, SignalError};
use crate::socket::{Event, Socket, SocketError, SocketHandle};
use crate::store::{Store, StoreError};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const UPLOAD_RETRIES: u32 = 3;
const SESSION_KIND: &str = "session";
const IDENTITY_KIND: &str = "identity-key";
const PEER_MESSAGE_KIND: &str = "peer-message";
const SENDER_KEY_KIND: &str = "sender-key";
const SENDER_KEY_MEMORY_KIND: &str = "sender-key-memory";
const APP_STATE_KEY_KIND: &str = "app-state-sync-key";
const APP_STATE_VERSION_KIND: &str = "app-state-sync-version";
const LID_TO_PN_KIND: &str = "lid-to-pn";
const COMPANION_DISPLAY: &str = "Chrome (Mac OS)";
const TCTOKEN_KIND: &str = "tctoken";
const PN_TO_LID_KIND: &str = "pn-to-lid";
const MAX_APP_STATE_ROUNDS: u32 = 16;
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RETRIES: u32 = 5;
const MAX_TRACKED_RETRIES: usize = 1000;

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
    #[error("signal: {0}")]
    Signal(#[from] SignalError),
    #[error("message: {0}")]
    Plaintext(#[from] message::PlaintextError),
    #[error("not connected")]
    NotConnected,
    #[error("not logged in")]
    NotLoggedIn,
    #[error("invalid jid {0}")]
    InvalidJid(String),
    #[error("unsupported encryption type {0}")]
    UnsupportedEncryption(String),
    #[error("message could not be encrypted for any device")]
    NoRecipients,
    #[error("media: {0}")]
    Media(#[from] MediaError),
    #[error("app state: {0}")]
    AppState(#[from] appstate::AppStateError),
    #[error("pairing: {0}")]
    Pairing(#[from] pairing::PairingError),
    #[error("pairing code: {0}")]
    PairingCode(#[from] pairing_code::PairingCodeError),
    #[error("this session is already linked to an account")]
    AlreadyRegistered,
    #[error("pairing code notification is incomplete")]
    InvalidPairingNotification,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum ClientEvent {
    Qr(String),
    Paired(Me),
    Connected(Me),
    Message { message: Box<IncomingMessage>, received_at: Instant, decrypted_at: Instant },
    HistorySync(Box<HistorySync>),
    AppState(Vec<appstate::Mutation>),
    GroupParticipants(groups::GroupParticipantsEvent),
    Call(CallEvent),
    Node(Node),
}

#[derive(Debug, Clone)]
pub struct CallEvent {
    pub id: String,
    pub from: String,
    pub chat: String,
    pub status: String,
    pub is_video: bool,
    pub is_group: bool,
    pub offline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatState {
    Composing,
    Recording,
    Paused,
}

#[derive(Clone)]
pub struct Client {
    creds: Arc<Mutex<Creds>>,
    creds_path: PathBuf,
    store: Store,
    upload_lock: Arc<Mutex<()>>,
    signal_lock: Arc<Mutex<()>>,
    socket: Arc<std::sync::Mutex<Option<SocketHandle>>>,
    retries: Arc<std::sync::Mutex<HashMap<String, u32>>>,
    http: reqwest::Client,
    events: mpsc::Sender<ClientEvent>,
    media_conn: Arc<Mutex<Option<(MediaConn, Instant)>>>,
    app_state_lock: Arc<Mutex<()>>,
    pairing_code: Arc<Mutex<Option<pairing_code::PairingCodeState>>>,
}

impl Client {
    pub async fn start(
        session_dir: &Path,
        version: [u32; 3],
    ) -> Result<(Self, mpsc::Receiver<ClientEvent>, JoinHandle<Result<(), ClientError>>), ClientError> {
        let creds_path = session_dir.join("creds.json");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder().timeout(HTTP_TIMEOUT).build().map_err(MediaError::from)?;
        let (events_tx, events_rx) = mpsc::channel(256);
        let client = Self {
            creds: Arc::new(Mutex::new(Creds::load_or_generate(&creds_path).await?)),
            creds_path,
            store: Store::open(&session_dir.join("keys.db")).await?,
            upload_lock: Arc::new(Mutex::new(())),
            signal_lock: Arc::new(Mutex::new(())),
            socket: Arc::new(std::sync::Mutex::new(None)),
            retries: Arc::new(std::sync::Mutex::new(HashMap::new())),
            http,
            events: events_tx.clone(),
            media_conn: Arc::new(Mutex::new(None)),
            app_state_lock: Arc::new(Mutex::new(())),
            pairing_code: Arc::new(Mutex::new(None)),
        };
        let runner = client.clone();
        let task = tokio::spawn(async move { runner.run(version, events_tx).await });
        Ok((client, events_rx, task))
    }

    fn socket(&self) -> Result<SocketHandle, ClientError> {
        self.socket.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone().ok_or(ClientError::NotConnected)
    }

    fn set_socket(&self, handle: Option<SocketHandle>) {
        *self.socket.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = handle;
    }

    pub async fn me(&self) -> Result<Me, ClientError> {
        self.creds.lock().await.me.clone().ok_or(ClientError::NotLoggedIn)
    }

    async fn run(self, version: [u32; 3], events: mpsc::Sender<ClientEvent>) -> Result<(), ClientError> {
        let mut backoff = MIN_BACKOFF;
        while !events.is_closed() {
            let snapshot = self.creds.lock().await.clone();
            let reason = match Socket::connect(&snapshot, version).await {
                Ok((socket, socket_events)) => {
                    self.set_socket(Some(socket.handle()));
                    let outcome = self.drive(socket.handle(), socket_events, &events).await;
                    self.set_socket(None);
                    socket.close();
                    let (reason, connected) = outcome?;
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
        &self,
        socket: SocketHandle,
        mut socket_events: mpsc::Receiver<Event>,
        events: &mpsc::Sender<ClientEvent>,
    ) -> Result<(SocketError, bool), ClientError> {
        let mut connected = false;
        while let Some(event) = socket_events.recv().await {
            let forwarded = match event {
                Event::Qr(qr) => ClientEvent::Qr(qr),
                Event::Node(node) if node.tag == "iq" && node.child("pair-success").is_some() => {
                    let paired = {
                        let creds = self.creds.lock().await;
                        pairing::configure_successful_pairing(&node, &creds)?
                    };
                    socket.send(paired.reply.clone()).await?;
                    *self.pairing_code.lock().await = None;
                    let mut creds = self.creds.lock().await;
                    creds.me = Some(paired.me.clone());
                    creds.account = Some(paired.account);
                    creds.platform = paired.platform;
                    creds.save(&self.creds_path).await?;
                    info!(jid = %paired.me.id, "paired");
                    ClientEvent::Paired(paired.me)
                }
                Event::Connected { lid } => {
                    connected = true;
                    let me = {
                        let mut creds = self.creds.lock().await;
                        let changed =
                            creds.me.as_mut().filter(|me| lid.is_some() && me.lid != lid).map(|me| me.lid = lid).is_some();
                        if changed {
                            creds.save(&self.creds_path).await?;
                        }
                        creds.me.clone()
                    };
                    tokio::spawn(self.clone().upload_pre_keys_if_required(socket.clone()));
                    tokio::spawn(self.clone().process_stored_peer_messages());
                    tokio::spawn(self.clone().resync_app_state(appstate::COLLECTIONS.map(str::to_owned).to_vec()));
                    match me {
                        Some(me) => ClientEvent::Connected(me),
                        None => continue,
                    }
                }
                Event::Node(node) if node.tag == "message" => {
                    let received_at = Instant::now();
                    match self.handle_message(&socket, &node).await {
                        Ok(Some(message)) => ClientEvent::Message { message: Box::new(message), received_at, decrypted_at: Instant::now() },
                        Ok(None) => continue,
                        Err(error) => {
                            warn!(%error, id = node.attr("id"), from = node.attr("from"), "failed to handle message");
                            continue;
                        }
                    }
                }
                Event::Node(node) if node.tag == "notification" => {
                    self.handle_notification(&socket, &node).await;
                    for event in groups::parse_participants_notification(&node) {
                        if matches!(event.action, groups::ParticipantAction::Remove | groups::ParticipantAction::Leave) {
                            self.rotate_sender_key(&event.group).await;
                        }
                        if events.send(ClientEvent::GroupParticipants(event)).await.is_err() {
                            break;
                        }
                    }
                    ClientEvent::Node(node)
                }
                Event::Node(node) if node.tag == "call" => {
                    if let Err(error) = socket.send(ack_node(&node, None)).await {
                        warn!(%error, "failed to ack call");
                    }
                    match parse_call(&node) {
                        Some(call) => ClientEvent::Call(call),
                        None => ClientEvent::Node(node),
                    }
                }
                Event::Node(node) if node.tag == "receipt" => {
                    if let Err(error) = socket.send(ack_node(&node, None)).await {
                        warn!(%error, "failed to ack receipt");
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

    async fn handle_notification(&self, socket: &SocketHandle, node: &Node) {
        if node.attr("type") == Some("privacy_token") {
            self.store_privacy_tokens(node).await;
        }
        if node.attr("type") == Some("link_code_companion_reg")
            && let Err(error) = self.finish_pairing_code(socket, node).await
        {
            warn!(%error, "failed to finish pairing code login");
        }
        if node.attr("type") == Some("server_sync") {
            let collections: Vec<String> = node
                .children()
                .iter()
                .filter(|child| child.tag == "collection")
                .filter_map(|collection| collection.attr("name").map(str::to_owned))
                .collect();
            if !collections.is_empty() {
                tokio::spawn(self.clone().resync_app_state(collections));
            }
        }
        if node.attr("type") == Some("encrypt") && node.attr("from") == Some(S_WHATSAPP_NET) {
            let count = prekeys::parse_count(node);
            if count.is_some_and(|count| count < MIN_PRE_KEY_COUNT) {
                let (client, socket) = (self.clone(), socket.clone());
                tokio::spawn(async move { log_upload(client.upload_pre_keys(&socket, MIN_PRE_KEY_COUNT).await) });
            }
        }
        let me_id = self.creds.lock().await.me.as_ref().map(|me| me.id.clone());
        if let Err(error) = socket.send(ack_node(node, me_id.as_deref())).await {
            warn!(%error, "failed to ack notification");
        }
    }

    async fn handle_message(&self, socket: &SocketHandle, node: &Node) -> Result<Option<IncomingMessage>, ClientError> {
        let me = self.me().await?;
        let Some(envelope) = message::envelope(node, &me) else {
            warn!(attrs = ?node.attrs, "unsupported message envelope");
            return Ok(None);
        };
        let category = node.attr("category");
        let mut decoded: Option<Message> = None;
        let mut failure = None;
        for child in node.children() {
            let Some(payload) = child.content_bytes() else { continue };
            let result = match (child.tag.as_str(), child.attr("type")) {
                ("plaintext", _) => Message::decode(payload).map_err(|error| ClientError::Plaintext(error.into())),
                ("enc", Some(kind @ ("pkmsg" | "msg"))) => self
                    .decrypt(&envelope.author, kind, payload)
                    .await
                    .and_then(|plaintext| Ok(message::decode_plaintext(&plaintext)?)),
                ("enc", Some("skmsg")) => self
                    .decrypt_group(&envelope.chat, &envelope.author, payload)
                    .await
                    .and_then(|plaintext| Ok(message::decode_plaintext(&plaintext)?)),
                ("enc", kind) => Err(ClientError::UnsupportedEncryption(kind.unwrap_or_default().to_owned())),
                _ => continue,
            };
            match result {
                Ok(message) => {
                    if let Err(error) = self.process_distribution(&envelope.author, &message).await {
                        warn!(%error, id = %envelope.id, "failed to process sender key distribution");
                    }
                    let mut merged = decoded.take().unwrap_or_default();
                    merged.merge(message.encode_to_vec().as_slice()).map_err(|error| ClientError::Plaintext(error.into()))?;
                    decoded = Some(merged);
                }
                Err(error) => failure = Some(error),
            }
        }
        self.store_addressing_mappings(node).await;
        let retry_key = format!("{}:{}", envelope.id, node.attr("participant").unwrap_or_default());
        let Some(decoded) = decoded.filter(|_| failure.is_none() || category == Some("peer")) else {
            let error = failure.unwrap_or(ClientError::UnsupportedEncryption("none".into()));
            if category != Some("peer") {
                warn!(%error, id = %envelope.id, from = node.attr("from"), "failed to decrypt, requesting retry");
                if let Err(retry_error) = self.request_retry(socket, node, &me, &retry_key).await {
                    warn!(error = %retry_error, "failed to send retry receipt");
                }
                return Ok(None);
            }
            return Err(error);
        };
        self.retries.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&retry_key);
        if let Some(error) = failure {
            warn!(%error, id = %envelope.id, "peer message partially failed to decrypt");
        }
        let history_notification = decoded.protocol_message.as_ref().and_then(|protocol| protocol.history_sync_notification.clone());
        self.process_protocol_message(&decoded).await?;
        socket.send(message::receipt(&envelope, category)).await?;
        if history_notification.is_some() {
            socket
                .send(Node::new("receipt", &[("id", &envelope.id), ("to", &envelope.chat), ("type", "hist_sync")], Content::None))
                .await?;
        }
        Ok(Some(IncomingMessage {
            id: envelope.id,
            chat: envelope.chat,
            sender: envelope.author,
            from_me: envelope.from_me,
            category: category.map(str::to_owned),
            push_name: node.attr("notify").map(str::to_owned),
            timestamp: node.attr("t").and_then(|value| value.parse().ok()).unwrap_or_default(),
            offline: node.attr("offline").is_some(),
            message: decoded,
        }))
    }

    async fn process_protocol_message(&self, decoded: &Message) -> Result<(), ClientError> {
        let Some(protocol) = &decoded.protocol_message else { return Ok(()) };
        if let Some(share) = &protocol.app_state_sync_key_share {
            let entries: Vec<(String, Option<Vec<u8>>)> = share
                .keys
                .iter()
                .filter_map(|key| {
                    let id = key.key_id.as_ref()?.key_id.as_ref()?;
                    Some((STANDARD.encode(id), Some(key.key_data.as_ref()?.encode_to_vec())))
                })
                .collect();
            if !entries.is_empty() {
                info!(keys = entries.len(), "stored app state sync keys");
                self.store.set(APP_STATE_KEY_KIND, entries).await?;
                tokio::spawn(self.clone().resync_app_state(appstate::COLLECTIONS.map(str::to_owned).to_vec()));
            }
        }
        if let Some(notification) = protocol.history_sync_notification.clone() {
            let client = self.clone();
            tokio::spawn(async move {
                match history::fetch(&client.http, &notification).await {
                    Ok(history) => {
                        info!(
                            sync_type = history.sync_type,
                            chunk = history.chunk_order,
                            conversations = history.conversations.len(),
                            pushnames = history.pushnames.len(),
                            "history sync received"
                        );
                        let _ = client.events.send(ClientEvent::HistorySync(Box::new(history))).await;
                    }
                    Err(error) => warn!(%error, "failed to fetch history sync"),
                }
            });
        }
        Ok(())
    }

    async fn process_stored_peer_messages(self) {
        let stored = match self.store.list(PEER_MESSAGE_KIND).await {
            Ok(stored) => stored,
            Err(error) => return warn!(%error, "failed to read stored peer messages"),
        };
        for (id, bytes) in stored {
            let processed = match Message::decode(bytes.as_slice()) {
                Ok(message) => self.process_protocol_message(&message).await,
                Err(error) => Err(ClientError::Plaintext(error.into())),
            };
            if let Err(error) = processed {
                warn!(%error, id, "failed to process stored peer message");
                continue;
            }
            if let Err(error) = self.store.set(PEER_MESSAGE_KIND, vec![(id, None)]).await {
                warn!(%error, "failed to clear stored peer message");
            }
        }
    }

    async fn app_state_keys(&self) -> Result<appstate::KeyRing, ClientError> {
        let mut keys = appstate::KeyRing::new();
        for (id, bytes) in self.store.list(APP_STATE_KEY_KIND).await? {
            let (Ok(key_id), Ok(data)) = (STANDARD.decode(&id), AppStateSyncKeyData::decode(bytes.as_slice())) else { continue };
            if let Some(key_data) = data.key_data {
                keys.insert(key_id, appstate::expand_keys(&key_data));
            }
        }
        Ok(keys)
    }

    async fn load_app_state(&self, name: &str) -> Result<appstate::CollectionState, ClientError> {
        match self.store.get(APP_STATE_VERSION_KIND, vec![name.to_owned()]).await?.remove(name) {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(appstate::CollectionState::default()),
        }
    }

    async fn store_app_state(&self, name: &str, state: &appstate::CollectionState) -> Result<(), ClientError> {
        Ok(self.store.set(APP_STATE_VERSION_KIND, vec![(name.to_owned(), Some(serde_json::to_vec(state)?))]).await?)
    }

    async fn download_blob(&self, blob: &ExternalBlobReference) -> Result<Vec<u8>, ClientError> {
        let reference = media::MediaRef {
            media_type: "md-app-state",
            url: None,
            direct_path: blob.direct_path.clone(),
            media_key: blob.media_key.clone().unwrap_or_default(),
            file_sha256: blob.file_sha256.clone(),
            file_enc_sha256: blob.file_enc_sha256.clone(),
            mimetype: None,
        };
        Ok(media::download(&self.http, &reference).await?)
    }

    async fn resync_app_state(self, collections: Vec<String>) {
        let _guard = self.app_state_lock.lock().await;
        if let Err(error) = self.resync_app_state_inner(collections).await {
            warn!(%error, "app state sync failed");
        }
    }

    async fn resync_app_state_inner(&self, collections: Vec<String>) -> Result<(), ClientError> {
        let keys = self.app_state_keys().await?;
        if keys.is_empty() {
            debug!("no app state sync keys yet, skipping app state sync");
            return Ok(());
        }
        let mut pending = collections;
        let mut rounds = 0;
        while !pending.is_empty() && rounds < MAX_APP_STATE_ROUNDS {
            rounds += 1;
            let mut states = HashMap::new();
            let mut nodes = Vec::new();
            for name in &pending {
                let state = self.load_app_state(name).await?;
                let version = state.version.to_string();
                let return_snapshot = (state.version == 0).to_string();
                nodes.push(Node::new(
                    "collection",
                    &[("name", name), ("version", &version), ("return_snapshot", &return_snapshot)],
                    Content::None,
                ));
                states.insert(name.clone(), state);
            }
            let response = self
                .socket()?
                .query(Node::new(
                    "iq",
                    &[("to", S_WHATSAPP_NET), ("xmlns", "w:sync:app:state"), ("type", "set")],
                    Content::Nodes(vec![Node::new("sync", &[], Content::Nodes(nodes))]),
                ))
                .await?;
            let mut next_pending = Vec::new();
            for collection in response.child("sync").map(Node::children).unwrap_or_default() {
                let Some(name) = collection.attr("name") else { continue };
                let mut state = states.remove(name).unwrap_or_default();
                match self.apply_collection(name, collection, &mut state, &keys).await {
                    Ok(mutations) => {
                        self.store_app_state(name, &state).await?;
                        self.apply_own_settings(&mutations).await?;
                        info!(collection = name, version = state.version, mutations = mutations.len(), "app state synced");
                        if !mutations.is_empty() {
                            let _ = self.events.send(ClientEvent::AppState(mutations)).await;
                        }
                        if collection.attr("has_more_patches") == Some("true") {
                            next_pending.push(name.to_owned());
                        }
                    }
                    Err(error) => warn!(%error, collection = name, "failed to sync app state collection"),
                }
            }
            pending = next_pending;
        }
        Ok(())
    }

    async fn apply_collection(
        &self,
        name: &str,
        collection: &Node,
        state: &mut appstate::CollectionState,
        keys: &appstate::KeyRing,
    ) -> Result<Vec<appstate::Mutation>, ClientError> {
        if let Some(error) = collection.child("error") {
            return Err(ClientError::Socket(SocketError::Query {
                code: error.attr("code").unwrap_or_default().to_owned(),
                text: error.attr("text").unwrap_or("app state error").to_owned(),
            }));
        }
        let mut mutations = Vec::new();
        if let Some(content) = collection.child("snapshot").and_then(Node::content_bytes) {
            let blob = ExternalBlobReference::decode(content).map_err(|error| ClientError::Plaintext(error.into()))?;
            let snapshot = SyncdSnapshot::decode(self.download_blob(&blob).await?.as_slice()).map_err(|error| ClientError::Plaintext(error.into()))?;
            let (restored, decoded) = appstate::decode_snapshot(name, &snapshot, keys)?;
            if !decoded.verified {
                warn!(collection = name, version = restored.version, "app state snapshot mac mismatch, keeping partial state");
            }
            *state = restored;
            mutations.extend(decoded.mutations);
        }
        let patches_node = collection.child("patches").unwrap_or(collection);
        let base_version: u64 = collection.attr("version").and_then(|version| version.parse().ok()).unwrap_or(state.version);
        for patch_node in patches_node.children().iter().filter(|child| child.tag == "patch") {
            let Some(content) = patch_node.content_bytes() else { continue };
            let mut patch = SyncdPatch::decode(content).map_err(|error| ClientError::Plaintext(error.into()))?;
            if patch.version.is_none() {
                patch.version = Some(SyncdVersion { version: Some(base_version + 1) });
            }
            if let Some(external) = patch.external_mutations.clone() {
                let downloaded =
                    SyncdMutations::decode(self.download_blob(&external).await?.as_slice()).map_err(|error| ClientError::Plaintext(error.into()))?;
                patch.mutations.extend(downloaded.mutations);
            }
            match appstate::decode_patch(name, &patch, state, keys) {
                Ok(decoded) => {
                    mutations.extend(decoded.mutations);
                    if !decoded.verified {
                        warn!(collection = name, version = state.version, "app state lt hash mismatch, skipping remaining patches");
                        break;
                    }
                }
                Err(error @ appstate::AppStateError::MissingKey(_)) => return Err(error.into()),
                Err(error) => warn!(%error, collection = name, "failed to decode app state patch, skipping"),
            }
        }
        Ok(mutations)
    }

    async fn apply_own_settings(&self, mutations: &[appstate::Mutation]) -> Result<(), ClientError> {
        let push_name = mutations.iter().rev().find_map(|mutation| {
            mutation.action.as_ref()?.push_name_setting.as_ref()?.name.clone().filter(|name| !name.is_empty())
        });
        if let Some(name) = push_name {
            let mut creds = self.creds.lock().await;
            if let Some(me) = creds.me.as_mut().filter(|me| me.name.as_deref() != Some(name.as_str())) {
                me.name = Some(name);
                creds.save(&self.creds_path).await?;
            }
        }
        Ok(())
    }

    pub async fn store_lid_mappings(&self, pairs: &[(String, String)]) {
        let mut forward = Vec::new();
        let mut reverse = Vec::new();
        for (lid, pn) in pairs {
            let (Some(lid), Some(pn)) = (jid::parse(lid), jid::parse(pn)) else { continue };
            if lid.server != "lid" || pn.server != "s.whatsapp.net" || lid.user.is_empty() || pn.user.is_empty() {
                continue;
            }
            forward.push((lid.user.to_owned(), Some(pn.user.as_bytes().to_vec())));
            reverse.push((pn.user.to_owned(), Some(lid.user.as_bytes().to_vec())));
        }
        if forward.is_empty() {
            return;
        }
        if let Err(error) = self.store.set(LID_TO_PN_KIND, forward).await.and(self.store.set(PN_TO_LID_KIND, reverse).await) {
            warn!(%error, "failed to store lid mappings");
        }
    }

    async fn lookup_mapping(&self, kind: &str, jid_text: &str, server: &str) -> Result<Option<String>, ClientError> {
        let Some(user) = jid::parse(jid_text).map(|parts| parts.user.to_owned()) else { return Ok(None) };
        let found = self.store.get(kind, vec![user.clone()]).await?.remove(&user);
        Ok(found.map(|bytes| format!("{}@{server}", String::from_utf8_lossy(&bytes))))
    }

    pub async fn pn_for_lid(&self, lid: &str) -> Result<Option<String>, ClientError> {
        self.lookup_mapping(LID_TO_PN_KIND, lid, "s.whatsapp.net").await
    }

    pub async fn lid_for_pn(&self, pn: &str) -> Result<Option<String>, ClientError> {
        self.lookup_mapping(PN_TO_LID_KIND, pn, "lid").await
    }

    async fn store_addressing_mappings(&self, node: &Node) {
        let sender = node.attr("participant").or_else(|| node.attr("from")).unwrap_or_default();
        let mut pairs = Vec::new();
        if sender.ends_with("@lid") {
            if let Some(pn) = node.attr("participant_pn").or_else(|| node.attr("sender_pn")).or_else(|| node.attr("peer_recipient_pn")) {
                pairs.push((sender.to_owned(), pn.to_owned()));
            }
        } else if let Some(lid) = node.attr("participant_lid").or_else(|| node.attr("sender_lid")).or_else(|| node.attr("peer_recipient_lid")) {
            pairs.push((lid.to_owned(), sender.to_owned()));
        }
        if let (Some(recipient), Some(alt)) = (node.attr("recipient"), node.attr("recipient_pn").or_else(|| node.attr("recipient_lid"))) {
            if recipient.ends_with("@lid") {
                pairs.push((recipient.to_owned(), alt.to_owned()));
            } else {
                pairs.push((alt.to_owned(), recipient.to_owned()));
            }
        }
        self.store_lid_mappings(&pairs).await;
    }

    pub async fn request_pairing_code(&self, phone_number: &str) -> Result<String, ClientError> {
        if self.creds.lock().await.me.is_some() {
            return Err(ClientError::AlreadyRegistered);
        }
        let state = pairing_code::new_state(phone_number)?;
        let wrapped = pairing_code::wrap_ephemeral(&state);
        let noise_public = self.creds.lock().await.noise_key.public.to_vec();
        let node = Node::new(
            "iq",
            &[("to", S_WHATSAPP_NET), ("type", "set"), ("xmlns", "md")],
            Content::Nodes(vec![Node::new(
                "link_code_companion_reg",
                &[("jid", &state.phone_jid), ("stage", "companion_hello"), ("should_show_push_notification", "true")],
                Content::Nodes(vec![
                    Node::new("link_code_pairing_wrapped_companion_ephemeral_pub", &[], Content::Bytes(wrapped)),
                    Node::new("companion_server_auth_key_pub", &[], Content::Bytes(noise_public)),
                    Node::new("companion_platform_id", &[], Content::Bytes(payload::COMPANION_PLATFORM_ID.as_bytes().to_vec())),
                    Node::new("companion_platform_display", &[], Content::Bytes(COMPANION_DISPLAY.as_bytes().to_vec())),
                    Node::new("link_code_pairing_nonce", &[], Content::Bytes(b"0".to_vec())),
                ]),
            )]),
        );
        self.socket()?.query(node).await?;
        let code = state.code.clone();
        *self.pairing_code.lock().await = Some(state);
        Ok(code)
    }

    async fn finish_pairing_code(&self, socket: &SocketHandle, node: &Node) -> Result<(), ClientError> {
        let Some(state) = self.pairing_code.lock().await.clone() else {
            return Ok(());
        };
        let registration = node.child("link_code_companion_reg").ok_or(ClientError::InvalidPairingNotification)?;
        let bytes_of = |tag: &str| registration.child(tag).and_then(Node::content_bytes).ok_or(ClientError::InvalidPairingNotification);
        let reference = bytes_of("link_code_pairing_ref")?.to_vec();
        let primary_identity: [u8; 32] =
            signal::raw_key(bytes_of("primary_identity_pub")?).map_err(|_| ClientError::InvalidPairingNotification)?;
        let wrapped_primary = bytes_of("link_code_pairing_wrapped_primary_ephemeral_pub")?;
        let identity_public = {
            let mut creds = self.creds.lock().await;
            let finish = pairing_code::companion_finish(&state, &creds.signed_identity_key, &primary_identity, wrapped_primary)?;
            creds.adv_secret_key = finish.adv_secret;
            creds.save(&self.creds_path).await?;
            (finish.wrapped_key_bundle, creds.signed_identity_key.public.to_vec())
        };
        socket
            .query(Node::new(
                "iq",
                &[("to", S_WHATSAPP_NET), ("type", "set"), ("xmlns", "md")],
                Content::Nodes(vec![Node::new(
                    "link_code_companion_reg",
                    &[("jid", &state.phone_jid), ("stage", "companion_finish")],
                    Content::Nodes(vec![
                        Node::new("link_code_pairing_wrapped_key_bundle", &[], Content::Bytes(identity_public.0)),
                        Node::new("companion_identity_public", &[], Content::Bytes(identity_public.1)),
                        Node::new("link_code_pairing_ref", &[], Content::Bytes(reference)),
                    ]),
                )]),
            ))
            .await?;
        info!("pairing code accepted by the phone, waiting for pair-success");
        Ok(())
    }

    async fn token_storage_jid(&self, jid_text: &str) -> Option<String> {
        let parts = jid::parse(jid_text)?;
        let normalized = jid::format(parts.user, parts.server, None);
        if parts.server == "lid" {
            return Some(normalized);
        }
        Some(self.lid_for_pn(&normalized).await.ok().flatten().unwrap_or(normalized))
    }

    async fn store_privacy_tokens(&self, node: &Node) {
        let Some(tokens) = node.child("tokens") else { return };
        let sender = node.attr("sender_lid").filter(|lid| lid.ends_with("@lid")).or_else(|| node.attr("from"));
        for token in tokens.children().iter().filter(|token| token.tag == "token" && token.attr("type") == Some("trusted_contact")) {
            let (Some(bytes), Some(timestamp)) = (token.content_bytes(), token.attr("t").and_then(|t| t.parse::<u64>().ok())) else {
                continue;
            };
            let Some(storage) = (match sender.or_else(|| token.attr("jid")) {
                Some(owner) => self.token_storage_jid(owner).await,
                None => None,
            }) else {
                continue;
            };
            let existing = self.load_privacy_token(&storage).await;
            if existing.as_ref().is_some_and(|(_, existing_timestamp)| *existing_timestamp > timestamp) {
                continue;
            }
            let value = serde_json::json!({ "token": STANDARD.encode(bytes), "timestamp": timestamp });
            if let Err(error) = self.store.set(TCTOKEN_KIND, vec![(storage.clone(), Some(value.to_string().into_bytes()))]).await {
                warn!(%error, "failed to store privacy token");
            } else {
                debug!(jid = %storage, "stored privacy token");
            }
        }
    }

    async fn load_privacy_token(&self, storage: &str) -> Option<(Vec<u8>, u64)> {
        let bytes = self.store.get(TCTOKEN_KIND, vec![storage.to_owned()]).await.ok()?.remove(storage)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        Some((STANDARD.decode(value["token"].as_str()?).ok()?, value["timestamp"].as_u64()?))
    }

    async fn privacy_token_for(&self, chat: &str) -> Option<Vec<u8>> {
        let storage = self.token_storage_jid(chat).await?;
        let (token, timestamp) = self.load_privacy_token(&storage).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
        (!token.is_empty() && !privacy_token_expired(timestamp, now)).then_some(token)
    }

    pub async fn send_presence(&self, available: bool) -> Result<(), ClientError> {
        let me = self.me().await?;
        let name = me.name.clone().or_else(|| message::user_of(&me.id)).unwrap_or_default().replace('@', "");
        let kind = if available { "available" } else { "unavailable" };
        Ok(self.socket()?.send(Node::new("presence", &[("name", &name), ("type", kind)], Content::None)).await?)
    }

    pub async fn send_chat_state(&self, chat: &str, state: ChatState) -> Result<(), ClientError> {
        let me = self.me().await?;
        let from = if chat.ends_with("@lid") { me.lid.clone().unwrap_or(me.id.clone()) } else { me.id.clone() };
        let child = match state {
            ChatState::Composing => Node::new("composing", &[], Content::None),
            ChatState::Recording => Node::new("composing", &[("media", "audio")], Content::None),
            ChatState::Paused => Node::new("paused", &[], Content::None),
        };
        Ok(self.socket()?.send(Node::new("chatstate", &[("from", &from), ("to", chat)], Content::Nodes(vec![child]))).await?)
    }

    pub async fn read_messages(&self, messages: &[&IncomingMessage]) -> Result<(), ClientError> {
        let mut groups: BTreeMap<(String, Option<String>), Vec<String>> = BTreeMap::new();
        for message in messages.iter().filter(|message| !message.from_me) {
            let participant = message.chat.ends_with("@g.us").then(|| message.sender.clone());
            groups.entry((message.chat.clone(), participant)).or_default().push(message.id.clone());
        }
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs()).to_string();
        let socket = self.socket()?;
        for ((chat, participant), ids) in groups {
            let mut attrs = vec![("id", ids[0].as_str()), ("t", timestamp.as_str()), ("to", chat.as_str()), ("type", "read")];
            if let Some(participant) = participant.as_deref() {
                attrs.push(("participant", participant));
            }
            let content = if ids.len() > 1 {
                let items = ids[1..].iter().map(|id| Node::new("item", &[("id", id)], Content::None)).collect();
                Content::Nodes(vec![Node::new("list", &[], Content::Nodes(items))])
            } else {
                Content::None
            };
            socket.send(Node::new("receipt", &attrs, content)).await?;
        }
        Ok(())
    }

    pub async fn react(&self, target: &IncomingMessage, emoji: &str) -> Result<String, ClientError> {
        self.send_message(&target.chat, &message::reaction_message(&target.chat, target, emoji)).await
    }

    pub async fn edit_text(&self, chat: &str, id: &str, text: &str) -> Result<String, ClientError> {
        let me = self.me().await?;
        let message = message::edit_message(chat, id, text);
        let edit_id = message::generate_message_id(&me.id);
        self.relay(chat, &message, &edit_id, &me, &[("edit", "1")]).await?;
        Ok(edit_id)
    }

    pub async fn reject_call(&self, call: &CallEvent) -> Result<(), ClientError> {
        let me = self.me().await?;
        let node = Node::new(
            "call",
            &[("from", &me.id), ("to", &call.from)],
            Content::Nodes(vec![Node::new(
                "reject",
                &[("call-id", &call.id), ("call-creator", &call.from), ("count", "0")],
                Content::None,
            )]),
        );
        self.socket()?.query(node).await?;
        Ok(())
    }

    pub async fn profile_picture_url(&self, target: &str, high_resolution: bool) -> Result<Option<String>, ClientError> {
        let kind = if high_resolution { "image" } else { "preview" };
        let response = self
            .socket()?
            .query(Node::new(
                "iq",
                &[("target", target), ("to", S_WHATSAPP_NET), ("type", "get"), ("xmlns", "w:profile:picture")],
                Content::Nodes(vec![Node::new("picture", &[("type", kind), ("query", "url")], Content::None)]),
            ))
            .await;
        match response {
            Ok(response) => Ok(response.child("picture").and_then(|picture| picture.attr("url")).map(str::to_owned)),
            Err(SocketError::Query { code, .. }) if code == "404" || code == "401" => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn set_blocked(&self, target: &str, blocked: bool) -> Result<(), ClientError> {
        let (lid, pn) = if target.ends_with("@lid") {
            (Some(target.to_owned()), self.pn_for_lid(target).await?)
        } else {
            (self.lid_for_pn(target).await?, Some(target.to_owned()))
        };
        let lid = lid.ok_or_else(|| ClientError::InvalidJid(format!("{target} (LID belum diketahui)")))?;
        let action = if blocked { "block" } else { "unblock" };
        let mut attrs = vec![("action", action), ("jid", lid.as_str())];
        if blocked {
            attrs.push(("pn_jid", pn.as_deref().ok_or_else(|| ClientError::InvalidJid(format!("{target} (nomor belum diketahui)")))?));
        }
        self.socket()?
            .query(Node::new(
                "iq",
                &[("xmlns", "blocklist"), ("to", S_WHATSAPP_NET), ("type", "set")],
                Content::Nodes(vec![Node::new("item", &attrs, Content::None)]),
            ))
            .await?;
        Ok(())
    }

    pub async fn download_media(&self, message: &Message) -> Result<(Vec<u8>, Option<String>), ClientError> {
        let reference = media::media_ref(message).ok_or(MediaError::NoMedia)?;
        let bytes = media::download(&self.http, &reference).await?;
        Ok((bytes, reference.mimetype))
    }

    async fn request_retry(&self, socket: &SocketHandle, node: &Node, me: &Me, retry_key: &str) -> Result<(), ClientError> {
        let count = {
            let mut retries = self.retries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if retries.len() > MAX_TRACKED_RETRIES {
                retries.clear();
            }
            let count = retries.entry(retry_key.to_owned()).or_insert(0);
            *count += 1;
            *count
        };
        if count <= MAX_RETRIES {
            let count_text = count.to_string();
            let id = node.attr("id").unwrap_or_default();
            let mut attrs = vec![("id", id), ("type", "retry"), ("to", node.attr("from").unwrap_or_default())];
            for key in ["recipient", "participant"] {
                if let Some(value) = node.attr(key) {
                    attrs.push((key, value));
                }
            }
            let registration_id = u32::from(self.creds.lock().await.registration_id);
            let mut content = vec![
                Node::new(
                    "retry",
                    &[("count", &count_text), ("id", id), ("t", node.attr("t").unwrap_or_default()), ("v", "1"), ("error", "0")],
                    Content::None,
                ),
                Node::new("registration", &[], Content::Bytes(registration_id.to_be_bytes().to_vec())),
            ];
            if count > 1 {
                content.push(self.retry_keys().await?);
            }
            socket.send(Node::new("receipt", &attrs, Content::Nodes(content))).await?;
            info!(id, count, "sent retry receipt");
        } else {
            self.retries.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(retry_key);
        }
        let mut nack = ack_node(node, Some(&me.id));
        nack.attrs.push(("error".into(), "500".into()));
        socket.send(nack).await?;
        Ok(())
    }

    async fn retry_keys(&self) -> Result<Node, ClientError> {
        let (pre_key, creds) = {
            let _upload = self.upload_lock.lock().await;
            let mut pre_keys = self.reserve_pre_keys(1).await?;
            (pre_keys.pop(), self.creds.lock().await.clone())
        };
        let (id, key_pair) = pre_key.ok_or(SignalError::MissingPreKey(creds.first_unuploaded_pre_key_id))?;
        let mut keys = vec![
            Node::new("type", &[], Content::Bytes(vec![5])),
            Node::new("identity", &[], Content::Bytes(creds.signed_identity_key.public.to_vec())),
            Node::new(
                "key",
                &[],
                Content::Nodes(vec![
                    Node::new("id", &[], Content::Bytes(id.to_be_bytes()[1..].to_vec())),
                    Node::new("value", &[], Content::Bytes(key_pair.public.to_vec())),
                ]),
            ),
            prekeys::signed_pre_key_node(&creds.signed_pre_key),
        ];
        if let Some(account) = creds.account {
            keys.push(Node::new("device-identity", &[], Content::Bytes(account)));
        }
        Ok(Node::new("keys", &[], Content::Nodes(keys)))
    }

    async fn reserve_pre_keys(&self, count: u32) -> Result<Vec<(u32, KeyPair)>, ClientError> {
        let mut creds = self.creds.lock().await;
        let plan = prekeys::plan(&creds, count);
        let new_entries = plan
            .new_keys
            .iter()
            .map(|(id, key_pair)| Ok((id.to_string(), Some(serde_json::to_vec(key_pair)?))))
            .collect::<Result<Vec<_>, serde_json::Error>>()?;
        self.store.set(prekeys::STORE_KIND, new_entries).await?;
        creds.next_pre_key_id = plan.next_pre_key_id;
        creds.first_unuploaded_pre_key_id = plan.first_unuploaded_pre_key_id;
        creds.save(&self.creds_path).await?;
        let found = self.store.get(prekeys::STORE_KIND, plan.upload_range.clone().map(|id| id.to_string()).collect()).await?;
        let mut pre_keys = Vec::with_capacity(found.len());
        for id in plan.upload_range {
            if let Some(bytes) = found.get(&id.to_string()) {
                pre_keys.push((id, serde_json::from_slice::<KeyPair>(bytes)?));
            }
        }
        Ok(pre_keys)
    }

    async fn local_keys(&self) -> (KeyPair, u32, KeyPair) {
        let creds = self.creds.lock().await;
        (creds.signed_identity_key.clone(), u32::from(creds.registration_id), creds.signed_pre_key.key_pair.clone())
    }

    async fn load_record(&self, address: &str) -> Result<Option<SessionRecord>, ClientError> {
        match self.store.get(SESSION_KIND, vec![address.to_owned()]).await?.remove(address) {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    async fn store_record(&self, address: &str, record: &SessionRecord) -> Result<(), ClientError> {
        Ok(self.store.set(SESSION_KIND, vec![(address.to_owned(), Some(serde_json::to_vec(record)?))]).await?)
    }

    async fn save_identity(&self, address: &str, identity: &[u8; 32]) -> Result<(), ClientError> {
        let existing = self.store.get(IDENTITY_KIND, vec![address.to_owned()]).await?.remove(address);
        if existing.as_deref() == Some(identity.as_slice()) {
            return Ok(());
        }
        if existing.is_some() {
            info!(address, "identity key changed, resetting session");
            self.store.set(SESSION_KIND, vec![(address.to_owned(), None)]).await?;
        }
        Ok(self.store.set(IDENTITY_KIND, vec![(address.to_owned(), Some(identity.to_vec()))]).await?)
    }

    async fn decrypt(&self, author: &str, kind: &str, ciphertext: &[u8]) -> Result<Vec<u8>, ClientError> {
        let address = signal::address(author).ok_or_else(|| ClientError::InvalidJid(author.to_owned()))?;
        let (identity, registration_id, signed_pre_key) = self.local_keys().await;
        let local = LocalIdentity { identity: &identity, registration_id, signed_pre_key: &signed_pre_key };
        let _guard = self.signal_lock.lock().await;
        let decrypted = if kind == "pkmsg" {
            self.save_identity(&address, &signal::pre_key_message_identity(ciphertext)?).await?;
            let pre_key = match signal::pre_key_id(ciphertext)? {
                Some(id) => self.store.get(prekeys::STORE_KIND, vec![id.to_string()]).await?.remove(&id.to_string()),
                None => None,
            };
            let pre_key = pre_key.map(|bytes| serde_json::from_slice::<KeyPair>(&bytes)).transpose()?;
            let mut record = self.load_record(&address).await?.unwrap_or_default();
            let decrypted = record.decrypt_pre_key_message(ciphertext, &local, pre_key.as_ref())?;
            self.store_record(&address, &record).await?;
            if let Some(id) = decrypted.consumed_pre_key {
                self.store.set(prekeys::STORE_KIND, vec![(id.to_string(), None)]).await?;
            }
            decrypted
        } else {
            let mut record = self.load_record(&address).await?.ok_or(SignalError::NoSession)?;
            let decrypted = record.decrypt_message(ciphertext, &local)?;
            self.store_record(&address, &record).await?;
            decrypted
        };
        debug!(address, kind, "decrypted");
        Ok(decrypted.plaintext)
    }

    pub async fn ping(&self) -> Result<Duration, ClientError> {
        let socket = self.socket()?;
        let started = Instant::now();
        socket
            .query(Node::new(
                "iq",
                &[("to", S_WHATSAPP_NET), ("type", "get"), ("xmlns", "w:p")],
                Content::Nodes(vec![Node::new("ping", &[], Content::None)]),
            ))
            .await?;
        Ok(started.elapsed())
    }

    async fn media_conn(&self, refresh: bool) -> Result<MediaConn, ClientError> {
        let mut cached = self.media_conn.lock().await;
        if !refresh && let Some((conn, fetched)) = cached.as_ref().filter(|(conn, fetched)| fetched.elapsed() < conn.ttl) {
            debug!(age = ?fetched.elapsed(), "using cached media conn");
            return Ok(conn.clone());
        }
        let response = self
            .socket()?
            .query(Node::new(
                "iq",
                &[("type", "set"), ("xmlns", "w:m"), ("to", S_WHATSAPP_NET)],
                Content::Nodes(vec![Node::new("media_conn", &[], Content::None)]),
            ))
            .await?;
        let conn = media::parse_media_conn(&response).ok_or_else(|| MediaError::UploadFailed("invalid media_conn response".into()))?;
        *cached = Some((conn.clone(), Instant::now()));
        Ok(conn)
    }

    pub async fn send_media(&self, chat: &str, media: OutgoingMedia, quoted: Option<&IncomingMessage>) -> Result<String, ClientError> {
        self.send_media_with(chat, media, &MediaExtras::default(), quoted).await
    }

    pub async fn send_media_with(
        &self,
        chat: &str,
        media: OutgoingMedia,
        extras: &MediaExtras,
        quoted: Option<&IncomingMessage>,
    ) -> Result<String, ClientError> {
        let me = self.me().await?;
        let media_type = media.media_type();
        let encrypted = media::encrypt(media.data(), media_type)?;
        let uploaded = match media::upload(&self.http, &self.media_conn(false).await?, media_type, &encrypted).await {
            Ok(uploaded) => uploaded,
            Err(error) => {
                warn!(%error, "media upload failed, refreshing media conn");
                media::upload(&self.http, &self.media_conn(true).await?, media_type, &encrypted).await?
            }
        };
        let context = quoted.map(|quoted| message::quote_context(quoted, &me));
        let message = message::media_message(&media, &uploaded, &encrypted, context, extras);
        let id = message::generate_message_id(&me.id);
        self.relay(chat, &message, &id, &me, &[]).await?;
        Ok(id)
    }

    pub async fn send_text(&self, chat: &str, text: &str, quoted: Option<&IncomingMessage>) -> Result<String, ClientError> {
        self.send_text_with_mentions(chat, text, quoted, &[]).await
    }

    pub async fn send_text_with_mentions(
        &self,
        chat: &str,
        text: &str,
        quoted: Option<&IncomingMessage>,
        mentions: &[String],
    ) -> Result<String, ClientError> {
        let me = self.me().await?;
        let message = message::text_message_with_mentions(text, quoted, mentions, &me);
        let id = message::generate_message_id(&me.id);
        self.relay(chat, &message, &id, &me, &[]).await?;
        Ok(id)
    }

    pub async fn send_message(&self, chat: &str, message: &Message) -> Result<String, ClientError> {
        let me = self.me().await?;
        let id = message::generate_message_id(&me.id);
        self.relay(chat, message, &id, &me, &[]).await?;
        Ok(id)
    }

    pub async fn revoke(&self, chat: &str, target: &IncomingMessage) -> Result<String, ClientError> {
        let me = self.me().await?;
        let is_group = jid::parse(chat).is_some_and(|parts| parts.server == "g.us");
        let message = message::revoke_message(chat, target);
        let edit = if is_group && !target.from_me { "8" } else { "7" };
        let id = message::generate_message_id(&me.id);
        self.relay(chat, &message, &id, &me, &[("edit", edit)]).await?;
        Ok(id)
    }

    async fn group_query(&self, group: &str, kind: &str, content: Vec<Node>) -> Result<Node, ClientError> {
        Ok(self
            .socket()?
            .query(Node::new("iq", &[("type", kind), ("xmlns", "w:g2"), ("to", group)], Content::Nodes(content)))
            .await?)
    }

    pub async fn group_metadata(&self, group: &str) -> Result<groups::GroupMetadata, ClientError> {
        let response = self.group_query(group, "get", vec![Node::new("query", &[("request", "interactive")], Content::None)]).await?;
        let metadata = groups::parse_metadata(&response).ok_or_else(|| ClientError::InvalidJid(group.to_owned()))?;
        let pairs: Vec<(String, String)> = metadata
            .participants
            .iter()
            .filter_map(|participant| match (&participant.lid, &participant.phone_number) {
                (_, Some(pn)) if participant.jid.ends_with("@lid") => Some((participant.jid.clone(), pn.clone())),
                (Some(lid), _) => Some((lid.clone(), participant.jid.clone())),
                _ => None,
            })
            .collect();
        self.store_lid_mappings(&pairs).await;
        Ok(metadata)
    }

    pub async fn group_participants_update(
        &self,
        group: &str,
        participants: &[String],
        action: groups::ParticipantAction,
    ) -> Result<Vec<groups::ParticipantResult>, ClientError> {
        let nodes = participants.iter().map(|participant| Node::new("participant", &[("jid", participant)], Content::None)).collect();
        let response = self.group_query(group, "set", vec![Node::new(action.tag(), &[], Content::Nodes(nodes))]).await?;
        Ok(groups::parse_participant_results(&response, action))
    }

    pub async fn group_setting_update(&self, group: &str, setting: &str) -> Result<(), ClientError> {
        self.group_query(group, "set", vec![Node::new(setting, &[], Content::None)]).await?;
        Ok(())
    }

    pub async fn group_invite_code(&self, group: &str) -> Result<Option<String>, ClientError> {
        let response = self.group_query(group, "get", vec![Node::new("invite", &[], Content::None)]).await?;
        Ok(response.child("invite").and_then(|invite| invite.attr("code")).map(str::to_owned))
    }

    async fn relay(&self, chat: &str, message: &Message, id: &str, me: &Me, extra: &[(&str, &str)]) -> Result<(), ClientError> {
        let socket = self.socket()?;
        let chat_parts = jid::parse(chat).ok_or_else(|| ClientError::InvalidJid(chat.to_owned()))?;
        if chat_parts.server == "g.us" {
            return self.relay_group(&socket, chat, message, id, me, extra).await;
        }
        let own_pn = message::user_of(&me.id).ok_or_else(|| ClientError::InvalidJid(me.id.clone()))?;
        let own_lid = me.lid.as_deref().and_then(message::user_of);
        let sender_identity = match (&own_lid, chat_parts.server == "lid") {
            (Some(lid), true) => format!("{lid}@lid"),
            _ => format!("{own_pn}@s.whatsapp.net"),
        };
        let (devices, lid_pairs) = usync_devices(&socket, &[sender_identity, jid::format(chat_parts.user, chat_parts.server, None)]).await?;
        self.store_lid_mappings(&lid_pairs).await;
        let own_message = message::device_sent(chat, message);
        let recipients: Vec<(String, &Message)> = devices
            .into_iter()
            .filter(|device| !is_own_device(device, me))
            .map(|device| {
                let user = message::user_of(&device).unwrap_or_default();
                let own = user == own_pn || own_lid.as_deref() == Some(user.as_str());
                (device, if own { &own_message } else { message })
            })
            .collect();
        let enc_attrs = message::enc_attrs(message);
        let (participants, include_identity) = self.encrypt_participants(&socket, &recipients, &enc_attrs).await?;
        if participants.is_empty() {
            return Err(ClientError::NoRecipients);
        }
        let mut content = vec![Node::new("participants", &[], Content::Nodes(participants))];
        self.push_device_identity(&mut content, include_identity).await;
        if message.protocol_message.is_none()
            && let Some(token) = self.privacy_token_for(chat).await
        {
            content.push(Node::new("tctoken", &[], Content::Bytes(token)));
        }
        let stanza_type = message::stanza_type(message);
        let mut attrs = vec![("id", id), ("to", chat), ("type", stanza_type)];
        attrs.extend_from_slice(extra);
        socket.send(Node::new("message", &attrs, Content::Nodes(content))).await?;
        debug!(id, chat, devices = recipients.len(), "message relayed");
        Ok(())
    }

    async fn relay_group(
        &self,
        socket: &SocketHandle,
        group: &str,
        message: &Message,
        id: &str,
        me: &Me,
        extra: &[(&str, &str)],
    ) -> Result<(), ClientError> {
        let metadata = self.group_metadata(group).await?;
        let addressing_mode = if metadata.addressing_mode == "lid" { "lid" } else { "pn" };
        let expiration = metadata.ephemeral.map(|seconds| seconds.to_string());
        let members: Vec<String> = metadata.participants.iter().map(|participant| participant.jid.clone()).collect();
        let (devices, lid_pairs) = usync_devices(socket, &members).await?;
        self.store_lid_mappings(&lid_pairs).await;
        let devices: Vec<String> = devices.into_iter().filter(|device| !is_own_device(device, me)).collect();
        let sender_identity = match (&me.lid, addressing_mode) {
            (Some(lid), "lid") => lid.clone(),
            _ => me.id.clone(),
        };
        let sender_name =
            group::sender_key_name(group, &sender_identity).ok_or_else(|| ClientError::InvalidJid(sender_identity.clone()))?;

        let (distribution, ciphertext) = {
            let _guard = self.signal_lock.lock().await;
            let mut record = self.load_sender_key(&sender_name).await?;
            let distribution = record.distribution_message();
            let ciphertext = record.encrypt(&message::pad(&message.encode_to_vec()))?;
            self.store_sender_key(&sender_name, &record).await?;
            (distribution, ciphertext)
        };

        let mut memory = self.load_sender_key_memory(group).await?;
        let needs_key: Vec<String> = devices
            .into_iter()
            .filter(|device| !memory.contains(device))
            .filter(|device| jid::parse(device).is_some_and(|parts| !parts.server.starts_with("hosted") && parts.device != Some(99)))
            .collect();
        let distribution_message = Message {
            sender_key_distribution_message: Some(crate::proto::message::SenderKeyDistributionMessage {
                group_id: Some(group.to_owned()),
                axolotl_sender_key_distribution_message: Some(distribution),
            }),
            ..Default::default()
        };
        let recipients: Vec<(String, &Message)> = needs_key.iter().map(|device| (device.clone(), &distribution_message)).collect();
        let extra_enc_attrs = message::enc_attrs(message);
        let (participants, include_identity) = self.encrypt_participants(socket, &recipients, &extra_enc_attrs).await?;
        memory.extend(participants.iter().filter_map(|participant| participant.attr("jid").map(str::to_owned)));

        let mut enc_attrs = vec![("v", "2"), ("type", "skmsg")];
        enc_attrs.extend_from_slice(&extra_enc_attrs);
        let mut content = vec![Node::new("enc", &enc_attrs, Content::Bytes(ciphertext))];
        if !participants.is_empty() {
            content.push(Node::new("participants", &[], Content::Nodes(participants)));
        }
        self.push_device_identity(&mut content, include_identity).await;
        let stanza_type = message::stanza_type(message);
        let mut attrs = vec![("id", id), ("to", group), ("type", stanza_type), ("addressing_mode", addressing_mode)];
        if let Some(expiration) = expiration.as_deref() {
            attrs.push(("expiration", expiration));
        }
        attrs.extend_from_slice(extra);
        socket.send(Node::new("message", &attrs, Content::Nodes(content))).await?;
        self.store_sender_key_memory(group, &memory).await?;
        debug!(id, group, new_key_devices = needs_key.len(), "group message relayed");
        Ok(())
    }

    async fn encrypt_participants(
        &self,
        socket: &SocketHandle,
        recipients: &[(String, &Message)],
        extra_enc_attrs: &[(&str, &str)],
    ) -> Result<(Vec<Node>, bool), ClientError> {
        if recipients.is_empty() {
            return Ok((Vec::new(), false));
        }
        self.assert_sessions(socket, recipients.iter().map(|(device, _)| device.as_str())).await?;
        let (identity, registration_id, signed_pre_key) = self.local_keys().await;
        let local = LocalIdentity { identity: &identity, registration_id, signed_pre_key: &signed_pre_key };
        let mut participants = Vec::with_capacity(recipients.len());
        let mut include_identity = false;
        let _guard = self.signal_lock.lock().await;
        for (device, message) in recipients {
            match self.encrypt_for(device, &message::pad(&message.encode_to_vec()), &local).await {
                Ok(ciphertext) => {
                    include_identity |= matches!(ciphertext, signal::Ciphertext::PreKey(_));
                    let mut enc_attrs = vec![("v", "2"), ("type", ciphertext.kind())];
                    enc_attrs.extend_from_slice(extra_enc_attrs);
                    participants.push(Node::new(
                        "to",
                        &[("jid", device)],
                        Content::Nodes(vec![Node::new("enc", &enc_attrs, Content::Bytes(ciphertext.bytes().to_vec()))]),
                    ));
                }
                Err(error) => warn!(%error, device, "failed to encrypt for device"),
            }
        }
        Ok((participants, include_identity))
    }

    async fn push_device_identity(&self, content: &mut Vec<Node>, include: bool) {
        if include && let Some(account) = self.creds.lock().await.account.clone() {
            content.push(Node::new("device-identity", &[], Content::Bytes(account)));
        }
    }

    async fn load_sender_key(&self, name: &str) -> Result<SenderKeyRecord, ClientError> {
        match self.store.get(SENDER_KEY_KIND, vec![name.to_owned()]).await?.remove(name) {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(SenderKeyRecord::default()),
        }
    }

    async fn store_sender_key(&self, name: &str, record: &SenderKeyRecord) -> Result<(), ClientError> {
        Ok(self.store.set(SENDER_KEY_KIND, vec![(name.to_owned(), Some(serde_json::to_vec(record)?))]).await?)
    }

    async fn load_sender_key_memory(&self, group: &str) -> Result<BTreeSet<String>, ClientError> {
        match self.store.get(SENDER_KEY_MEMORY_KIND, vec![group.to_owned()]).await?.remove(group) {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(BTreeSet::new()),
        }
    }

    async fn store_sender_key_memory(&self, group: &str, memory: &BTreeSet<String>) -> Result<(), ClientError> {
        Ok(self.store.set(SENDER_KEY_MEMORY_KIND, vec![(group.to_owned(), Some(serde_json::to_vec(memory)?))]).await?)
    }

    async fn rotate_sender_key(&self, group: &str) {
        let Ok(me) = self.me().await else { return };
        let names: Vec<(String, Option<Vec<u8>>)> = [Some(me.id.as_str()), me.lid.as_deref()]
            .into_iter()
            .flatten()
            .filter_map(|identity| group::sender_key_name(group, identity))
            .map(|name| (name, None))
            .collect();
        let _guard = self.signal_lock.lock().await;
        let result = self.store.set(SENDER_KEY_KIND, names).await.and(self.store.set(SENDER_KEY_MEMORY_KIND, vec![(group.to_owned(), None)]).await);
        match result {
            Ok(()) => info!(group, "sender key rotated after a member left"),
            Err(error) => warn!(%error, group, "failed to rotate sender key"),
        }
    }

    async fn decrypt_group(&self, group: &str, author: &str, ciphertext: &[u8]) -> Result<Vec<u8>, ClientError> {
        let name = group::sender_key_name(group, author).ok_or_else(|| ClientError::InvalidJid(author.to_owned()))?;
        let _guard = self.signal_lock.lock().await;
        let mut record = self.load_sender_key(&name).await?;
        let plaintext = record.decrypt(ciphertext)?;
        self.store_sender_key(&name, &record).await?;
        Ok(plaintext)
    }

    async fn process_distribution(&self, author: &str, message: &Message) -> Result<(), ClientError> {
        let Some(distribution) = &message.sender_key_distribution_message else { return Ok(()) };
        let (Some(group), Some(serialized)) =
            (distribution.group_id.as_deref(), distribution.axolotl_sender_key_distribution_message.as_deref())
        else {
            return Ok(());
        };
        let name = group::sender_key_name(group, author).ok_or_else(|| ClientError::InvalidJid(author.to_owned()))?;
        let _guard = self.signal_lock.lock().await;
        let mut record = self.load_sender_key(&name).await?;
        record.process_distribution(serialized)?;
        self.store_sender_key(&name, &record).await?;
        debug!(name, "processed sender key distribution");
        Ok(())
    }

    async fn encrypt_for(&self, device: &str, plaintext: &[u8], local: &LocalIdentity<'_>) -> Result<signal::Ciphertext, ClientError> {
        let address = signal::address(device).ok_or_else(|| ClientError::InvalidJid(device.to_owned()))?;
        let mut record = self.load_record(&address).await?.ok_or(SignalError::NoSession)?;
        let ciphertext = record.encrypt(plaintext, local)?;
        self.store_record(&address, &record).await?;
        Ok(ciphertext)
    }

    async fn assert_sessions<'a>(&self, socket: &SocketHandle, devices: impl Iterator<Item = &'a str>) -> Result<(), ClientError> {
        let mut missing = Vec::new();
        for device in devices {
            let address = signal::address(device).ok_or_else(|| ClientError::InvalidJid(device.to_owned()))?;
            if !self.load_record(&address).await?.is_some_and(|record| record.has_open_session()) {
                missing.push(device.to_owned());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let users = missing.iter().map(|device| Node::new("user", &[("jid", device)], Content::None)).collect();
        let response = socket
            .query(Node::new(
                "iq",
                &[("xmlns", "encrypt"), ("type", "get"), ("to", S_WHATSAPP_NET)],
                Content::Nodes(vec![Node::new("key", &[], Content::Nodes(users))]),
            ))
            .await?;
        let (identity, registration_id, signed_pre_key) = self.local_keys().await;
        let local = LocalIdentity { identity: &identity, registration_id, signed_pre_key: &signed_pre_key };
        let _guard = self.signal_lock.lock().await;
        for user in response.child("list").map(Node::children).unwrap_or_default() {
            let Some(device) = user.attr("jid") else { continue };
            let bundle = match parse_bundle(user) {
                Some(bundle) => bundle,
                None => {
                    warn!(device, "missing or invalid pre-key bundle");
                    continue;
                }
            };
            let Some(address) = signal::address(device) else { continue };
            let mut record = self.load_record(&address).await?.unwrap_or_default();
            match record.init_outgoing(&bundle, &local) {
                Ok(()) => {
                    self.save_identity(&address, &bundle.identity_key).await?;
                    self.store_record(&address, &record).await?;
                }
                Err(error) => warn!(%error, device, "failed to build session"),
            }
        }
        Ok(())
    }

    async fn upload_pre_keys_if_required(self, socket: SocketHandle) {
        let server_count = match socket.query(prekeys::count_query()).await.map(|response| prekeys::parse_count(&response)) {
            Ok(Some(count)) => count,
            Ok(None) => return warn!("pre-key count response has no count"),
            Err(error) => return warn!(%error, "failed to query pre-key count"),
        };
        let count = if server_count == 0 { INITIAL_PRE_KEY_COUNT } else { MIN_PRE_KEY_COUNT };
        let current_id = self.creds.lock().await.next_pre_key_id.saturating_sub(1);
        let current_missing = match current_id {
            0 => false,
            id => match self.store.get(prekeys::STORE_KIND, vec![id.to_string()]).await {
                Ok(found) => found.is_empty(),
                Err(error) => return warn!(%error, "failed to read pre-key store"),
            },
        };
        info!(server_count, current_id, current_missing, "pre-key status");
        if server_count <= count || current_missing {
            log_upload(self.upload_pre_keys(&socket, count).await);
        }
    }

    async fn upload_pre_keys(&self, socket: &SocketHandle, count: u32) -> Result<usize, ClientError> {
        let _upload = self.upload_lock.lock().await;
        let pre_keys = self.reserve_pre_keys(count).await?;
        let node = prekeys::upload_node(&*self.creds.lock().await, &pre_keys);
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
}

fn is_own_device(device: &str, me: &Me) -> bool {
    device == me.id || Some(device) == me.lid.as_deref()
}

fn log_upload(result: Result<usize, ClientError>) {
    match result {
        Ok(uploaded) => info!(uploaded, "uploaded pre-keys"),
        Err(error) => warn!(%error, "failed to upload pre-keys"),
    }
}

async fn usync_devices(socket: &SocketHandle, users: &[String]) -> Result<(Vec<String>, Vec<(String, String)>), ClientError> {
    let sid: String = crypto::random_bytes::<8>().iter().map(|byte| format!("{byte:02x}")).collect();
    let list = users.iter().map(|user| Node::new("user", &[("jid", user)], Content::None)).collect();
    let response = socket
        .query(Node::new(
            "iq",
            &[("to", S_WHATSAPP_NET), ("type", "get"), ("xmlns", "usync")],
            Content::Nodes(vec![Node::new(
                "usync",
                &[("context", "message"), ("mode", "query"), ("sid", &sid), ("last", "true"), ("index", "0")],
                Content::Nodes(vec![
                    Node::new(
                        "query",
                        &[],
                        Content::Nodes(vec![
                            Node::new("devices", &[("version", "2")], Content::None),
                            Node::new("lid", &[], Content::None),
                        ]),
                    ),
                    Node::new("list", &[], Content::Nodes(list)),
                ]),
            )]),
        ))
        .await?;
    Ok((parse_usync_devices(&response), parse_usync_lids(&response)))
}

fn parse_usync_lids(response: &Node) -> Vec<(String, String)> {
    response
        .child("usync")
        .and_then(|usync| usync.child("list"))
        .map(Node::children)
        .unwrap_or_default()
        .iter()
        .filter_map(|user| {
            let pn = user.attr("jid").filter(|jid| jid.ends_with("@s.whatsapp.net"))?;
            let lid = user.child("lid")?.attr("val")?;
            Some((lid.to_owned(), pn.to_owned()))
        })
        .collect()
}

const TCTOKEN_BUCKET_SECONDS: u64 = 604_800;
const TCTOKEN_BUCKETS: u64 = 4;

fn privacy_token_expired(timestamp: u64, now: u64) -> bool {
    let cutoff = (now / TCTOKEN_BUCKET_SECONDS).saturating_sub(TCTOKEN_BUCKETS - 1) * TCTOKEN_BUCKET_SECONDS;
    timestamp < cutoff
}

fn parse_call(node: &Node) -> Option<CallEvent> {
    let info = node.children().first()?;
    Some(CallEvent {
        id: info.attr("call-id")?.to_owned(),
        from: info.attr("call-creator").or_else(|| info.attr("from")).or_else(|| node.attr("from"))?.to_owned(),
        chat: node.attr("from").unwrap_or_default().to_owned(),
        status: info.tag.clone(),
        is_video: info.child("video").is_some(),
        is_group: info.attr("type") == Some("group") || info.attr("group-jid").is_some(),
        offline: node.attr("offline").is_some(),
    })
}

fn parse_usync_devices(response: &Node) -> Vec<String> {
    let mut devices = Vec::new();
    let users = response.child("usync").and_then(|usync| usync.child("list")).map(Node::children).unwrap_or_default();
    for user in users {
        let Some(parts) = user.attr("jid").and_then(jid::parse) else { continue };
        let Some(device_list) = user.child("devices").and_then(|node| node.child("device-list")) else { continue };
        for device in device_list.children().iter().filter(|device| device.tag == "device") {
            let Some(id) = device.attr("id").and_then(|id| id.parse::<u32>().ok()) else { continue };
            if id != 0 && device.attr("key-index").is_none() {
                continue;
            }
            let server = match (device.attr("is_hosted") == Some("true"), parts.server) {
                (true, "lid") => "hosted.lid",
                (true, _) => "hosted",
                (false, server) => server,
            };
            devices.push(jid::format(parts.user, server, Some(id)));
        }
    }
    devices
}

fn child_uint(node: &Node, tag: &str) -> Option<u32> {
    let bytes = node.child(tag)?.content_bytes()?;
    (bytes.len() <= 4).then(|| bytes.iter().fold(0u32, |value, byte| (value << 8) | u32::from(*byte)))
}

fn child_key(node: &Node, tag: &str) -> Option<[u8; 32]> {
    signal::raw_key(node.child(tag)?.content_bytes()?).ok()
}

fn parse_bundle(user: &Node) -> Option<PreKeyBundle> {
    if user.child("error").is_some() {
        return None;
    }
    let signed = user.child("skey")?;
    Some(PreKeyBundle {
        registration_id: child_uint(user, "registration")?,
        identity_key: child_key(user, "identity")?,
        signed_pre_key_id: child_uint(signed, "id")?,
        signed_pre_key: child_key(signed, "value")?,
        signed_pre_key_signature: signed.child("signature")?.content_bytes()?.to_vec(),
        pre_key: user.child("key").and_then(|key| Some((child_uint(key, "id")?, child_key(key, "value")?))),
    })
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

    #[test]
    fn privacy_tokens_expire_after_the_bucketed_window() {
        let now = 1_800_000_000;
        let bucket_start = now / TCTOKEN_BUCKET_SECONDS * TCTOKEN_BUCKET_SECONDS;
        let cutoff = bucket_start - 3 * TCTOKEN_BUCKET_SECONDS;
        assert!(!privacy_token_expired(now, now));
        assert!(!privacy_token_expired(cutoff, now));
        assert!(privacy_token_expired(cutoff - 1, now));
    }

    #[test]
    fn parses_calls_and_usync_lids() {
        let call = Node::new(
            "call",
            &[("from", "111@lid"), ("id", "1")],
            Content::Nodes(vec![Node::new(
                "offer",
                &[("call-id", "C1"), ("call-creator", "111@lid")],
                Content::Nodes(vec![Node::new("video", &[], Content::None)]),
            )]),
        );
        let parsed = parse_call(&call).unwrap();
        assert_eq!((parsed.id.as_str(), parsed.from.as_str(), parsed.status.as_str(), parsed.is_video), ("C1", "111@lid", "offer", true));

        let user = Node::new(
            "user",
            &[("jid", "6281200000000@s.whatsapp.net")],
            Content::Nodes(vec![Node::new("lid", &[("val", "100000000000001@lid")], Content::None)]),
        );
        let response = Node::new(
            "iq",
            &[],
            Content::Nodes(vec![Node::new("usync", &[], Content::Nodes(vec![Node::new("list", &[], Content::Nodes(vec![user]))]))]),
        );
        assert_eq!(parse_usync_lids(&response), [("100000000000001@lid".to_owned(), "6281200000000@s.whatsapp.net".to_owned())]);
    }

    #[test]
    fn usync_and_bundle_parsing() {
        let device = |id: &str, key_index: Option<&str>| {
            let mut attrs = vec![("id", id)];
            if let Some(key_index) = key_index {
                attrs.push(("key-index", key_index));
            }
            Node::new("device", &attrs, Content::None)
        };
        let user = Node::new(
            "user",
            &[("jid", "111@lid")],
            Content::Nodes(vec![Node::new(
                "devices",
                &[],
                Content::Nodes(vec![Node::new(
                    "device-list",
                    &[],
                    Content::Nodes(vec![device("0", None), device("5", Some("2")), device("7", None)]),
                )]),
            )]),
        );
        let response = Node::new(
            "iq",
            &[("type", "result")],
            Content::Nodes(vec![Node::new("usync", &[], Content::Nodes(vec![Node::new("list", &[], Content::Nodes(vec![user]))]))]),
        );
        assert_eq!(parse_usync_devices(&response), ["111@lid", "111:5@lid"]);

        let identity = KeyPair::generate();
        let signed = KeyPair::generate();
        let bytes = |value: Vec<u8>| Content::Bytes(value);
        let user = Node::new(
            "user",
            &[("jid", "111:5@lid")],
            Content::Nodes(vec![
                Node::new("registration", &[], bytes(vec![0, 0, 1, 2])),
                Node::new("identity", &[], bytes(identity.public.to_vec())),
                Node::new(
                    "skey",
                    &[],
                    Content::Nodes(vec![
                        Node::new("id", &[], bytes(vec![0, 0, 9])),
                        Node::new("value", &[], bytes(signed.public.to_vec())),
                        Node::new("signature", &[], bytes(vec![7; 64])),
                    ]),
                ),
            ]),
        );
        let bundle = parse_bundle(&user).unwrap();
        assert_eq!((bundle.registration_id, bundle.signed_pre_key_id, bundle.pre_key), (258, 9, None));
        assert_eq!(bundle.identity_key, identity.public);
    }
}
