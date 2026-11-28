use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{self, Message as WsMessage};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::auth::Creds;
use crate::binary::jid::S_WHATSAPP_NET;
use crate::binary::{self, Content, Node};
use crate::crypto::{self, KeyPair};
use crate::noise::{FrameCodec, Handshake, NOISE_WA_HEADER, NoiseError, Transport};
use crate::pairing::{self, Paired, PairingError};
use crate::payload;
use crate::proto::HandshakeMessage;
use crate::proto::handshake_message::{ClientFinish, ClientHello};

pub const WS_URL: &str = "wss://web.whatsapp.com/ws/chat";
const ORIGIN: &str = "https://web.whatsapp.com";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_GRACE: Duration = Duration::from_secs(5);
const FIRST_QR_TTL: Duration = Duration::from_secs(60);
const NEXT_QR_TTL: Duration = Duration::from_secs(20);
const QR_PREFIX: &str = "https://wa.me/settings/linked_devices#";
const EVENT_BUFFER: usize = 256;
const OUTGOING_BUFFER: usize = 256;
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, thiserror::Error)]
pub enum SocketError {
    #[error("websocket: {0}")]
    WebSocket(#[from] tungstenite::Error),
    #[error("noise: {0}")]
    Noise(#[from] NoiseError),
    #[error("protobuf: {0}")]
    Proto(#[from] prost::DecodeError),
    #[error("binary decode: {0}")]
    Decode(#[from] binary::DecodeError),
    #[error("binary encode: {0}")]
    Encode(#[from] binary::EncodeError),
    #[error("handshake: {0}")]
    Handshake(&'static str),
    #[error("connection timed out")]
    Timeout,
    #[error("connection closed")]
    Closed,
    #[error("connection lost, no data for too long")]
    ConnectionLost,
    #[error("all QR refs expired without pairing")]
    QrRefsExhausted,
    #[error("server terminated the stream")]
    StreamEnd,
    #[error("pairing: {0}")]
    Pairing(#[from] PairingError),
    #[error("stream error {0}")]
    StreamError(String),
    #[error("connection failure, reason {0}")]
    Failure(String),
    #[error("query timed out")]
    QueryTimeout,
    #[error("query failed with code {code}: {text}")]
    Query { code: String, text: String },
}

impl SocketError {
    pub fn is_restart_required(&self) -> bool {
        matches!(self, Self::StreamError(code) if code == "515")
    }

    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::WebSocket(_) | Self::Timeout | Self::Closed | Self::ConnectionLost | Self::StreamEnd | Self::QueryTimeout
        )
    }
}

#[derive(Debug)]
pub enum Event {
    Qr(String),
    Paired(Paired),
    Connected { lid: Option<String> },
    Node(Node),
    Closed(SocketError),
}

struct Outgoing {
    node: Node,
    reply: Option<oneshot::Sender<Node>>,
}

#[derive(Clone)]
pub struct SocketHandle {
    outgoing: mpsc::Sender<Outgoing>,
}

impl SocketHandle {
    pub async fn send(&self, node: Node) -> Result<(), SocketError> {
        self.outgoing.send(Outgoing { node, reply: None }).await.map_err(|_| SocketError::Closed)
    }

    pub async fn query(&self, node: Node) -> Result<Node, SocketError> {
        let (reply, response) = oneshot::channel();
        self.outgoing.send(Outgoing { node, reply: Some(reply) }).await.map_err(|_| SocketError::Closed)?;
        let response =
            timeout(QUERY_TIMEOUT, response).await.map_err(|_| SocketError::QueryTimeout)?.map_err(|_| SocketError::Closed)?;
        if let Some(error) = response.child("error") {
            return Err(SocketError::Query {
                code: error.attr("code").unwrap_or_default().to_owned(),
                text: error.attr("text").unwrap_or("unknown error").to_owned(),
            });
        }
        Ok(response)
    }
}

pub struct Socket {
    handle: SocketHandle,
    task: JoinHandle<()>,
}

impl Socket {
    pub async fn connect(creds: &Creds, version: [u32; 3]) -> Result<(Self, mpsc::Receiver<Event>), SocketError> {
        let (ws, transport, codec) = timeout(CONNECT_TIMEOUT, open_and_handshake(creds, version))
            .await
            .map_err(|_| SocketError::Timeout)??;
        let (events_tx, events_rx) = mpsc::channel(EVENT_BUFFER);
        let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING_BUFFER);
        let connection = Connection::new(ws, transport, codec, creds);
        let task = tokio::spawn(connection.run(outgoing_rx, events_tx));
        Ok((Self { handle: SocketHandle { outgoing: outgoing_tx }, task }, events_rx))
    }

    pub fn handle(&self) -> SocketHandle {
        self.handle.clone()
    }

    pub fn close(self) {
        self.task.abort();
    }
}

async fn open_and_handshake(creds: &Creds, version: [u32; 3]) -> Result<(Ws, Transport, FrameCodec), SocketError> {
    let mut request = WS_URL.into_client_request()?;
    request.headers_mut().insert("Origin", HeaderValue::from_static(ORIGIN));
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await?;

    let ephemeral = KeyPair::generate();
    let mut handshake = Handshake::new(&NOISE_WA_HEADER, &ephemeral.public);
    let mut codec = FrameCodec::new(None);

    let hello = HandshakeMessage {
        client_hello: Some(ClientHello { ephemeral: Some(ephemeral.public.to_vec()), ..Default::default() }),
        ..Default::default()
    };
    ws.send(WsMessage::binary(codec.encode(&hello.encode_to_vec())?)).await?;

    let server_frame = read_raw_frame(&mut ws, &mut codec).await?;
    let server_hello = HandshakeMessage::decode(server_frame.as_slice())?
        .server_hello
        .ok_or(SocketError::Handshake("missing server hello"))?;
    let encrypted_noise_key = handshake.process_server_hello(&server_hello, &ephemeral, &creds.noise_key)?;

    let client_payload = match &creds.me {
        Some(me) => payload::login_payload(&me.id, version).ok_or(SocketError::Handshake("stored account jid is invalid"))?,
        None => payload::registration_payload(creds, version),
    };
    let finish = HandshakeMessage {
        client_finish: Some(ClientFinish {
            r#static: Some(encrypted_noise_key),
            payload: Some(handshake.encrypt(&client_payload.encode_to_vec())),
            ..Default::default()
        }),
        ..Default::default()
    };
    ws.send(WsMessage::binary(codec.encode(&finish.encode_to_vec())?)).await?;

    Ok((ws, handshake.finish(), codec))
}

async fn read_raw_frame(ws: &mut Ws, codec: &mut FrameCodec) -> Result<Vec<u8>, SocketError> {
    loop {
        if let Some(frame) = codec.next_frame() {
            return Ok(frame);
        }
        match ws.next().await.ok_or(SocketError::Closed)?? {
            WsMessage::Binary(data) => codec.push(&data),
            WsMessage::Close(_) => return Err(SocketError::Closed),
            _ => {}
        }
    }
}

struct QrRotation {
    refs: VecDeque<String>,
    deadline: Instant,
    shown: usize,
}

struct Connection {
    sink: SplitSink<Ws, WsMessage>,
    stream: SplitStream<Ws>,
    transport: Transport,
    codec: FrameCodec,
    qr_keys: String,
    tag_prefix: String,
    epoch: u64,
    last_received: Instant,
    qr: Option<QrRotation>,
    creds: Creds,
    pending: HashMap<String, oneshot::Sender<Node>>,
}

impl Connection {
    fn new(ws: Ws, transport: Transport, codec: FrameCodec, creds: &Creds) -> Self {
        let (sink, stream) = ws.split();
        let random: [u8; 4] = crypto::random_bytes();
        let qr_keys = [
            STANDARD.encode(creds.noise_key.public),
            STANDARD.encode(creds.signed_identity_key.public),
            STANDARD.encode(creds.adv_secret_key),
            payload::COMPANION_PLATFORM_ID.to_owned(),
        ]
        .join(",");
        Self {
            sink,
            stream,
            transport,
            codec,
            qr_keys,
            tag_prefix: format!(
                "{}.{}-",
                u16::from_be_bytes([random[0], random[1]]),
                u16::from_be_bytes([random[2], random[3]])
            ),
            epoch: 1,
            last_received: Instant::now(),
            qr: None,
            creds: creds.clone(),
            pending: HashMap::new(),
        }
    }

    async fn run(mut self, mut outgoing: mpsc::Receiver<Outgoing>, events: mpsc::Sender<Event>) {
        let reason = self.drive(&mut outgoing, &events).await;
        let _ = self.sink.close().await;
        let _ = events.send(Event::Closed(reason)).await;
    }

    async fn drive(&mut self, outgoing: &mut mpsc::Receiver<Outgoing>, events: &mpsc::Sender<Event>) -> SocketError {
        let mut keepalive = tokio::time::interval_at(Instant::now() + KEEPALIVE_INTERVAL, KEEPALIVE_INTERVAL);
        loop {
            let qr_deadline = self.qr.as_ref().map(|rotation| rotation.deadline);
            let step = tokio::select! {
                message = self.stream.next() => match message {
                    Some(Ok(WsMessage::Binary(data))) => self.receive(&data, events).await,
                    Some(Ok(WsMessage::Close(_))) | None => Err(SocketError::Closed),
                    Some(Ok(_)) => Ok(()),
                    Some(Err(error)) => Err(error.into()),
                },
                node = outgoing.recv() => match node {
                    Some(outgoing) => self.send_outgoing(outgoing).await,
                    None => Err(SocketError::Closed),
                },
                _ = keepalive.tick() => self.keepalive().await,
                _ = sleep_until_optional(qr_deadline) => self.rotate_qr(events).await,
            };
            if let Err(reason) = step {
                return reason;
            }
        }
    }

    fn next_tag(&mut self) -> String {
        let tag = format!("{}{}", self.tag_prefix, self.epoch);
        self.epoch += 1;
        tag
    }

    async fn send_outgoing(&mut self, Outgoing { mut node, reply }: Outgoing) -> Result<(), SocketError> {
        if let Some(reply) = reply {
            let id = match node.attr("id") {
                Some(id) => id.to_owned(),
                None => {
                    let id = self.next_tag();
                    node.attrs.push(("id".into(), id.clone()));
                    id
                }
            };
            self.pending.insert(id, reply);
        }
        self.send_node(&node).await
    }

    async fn send_node(&mut self, node: &Node) -> Result<(), SocketError> {
        let encrypted = self.transport.encrypt(&binary::encode(node)?);
        let frame = self.codec.encode(&encrypted)?;
        self.sink.send(WsMessage::binary(frame)).await?;
        Ok(())
    }

    async fn receive(&mut self, data: &[u8], events: &mpsc::Sender<Event>) -> Result<(), SocketError> {
        self.last_received = Instant::now();
        self.codec.push(data);
        while let Some(frame) = self.codec.next_frame() {
            let node = binary::decode(&self.transport.decrypt(&frame)?)?;
            self.handle(node, events).await?;
        }
        Ok(())
    }

    async fn handle(&mut self, node: Node, events: &mpsc::Sender<Event>) -> Result<(), SocketError> {
        if let Some(reply) = node.attr("id").and_then(|id| self.pending.remove(id)) {
            let _ = reply.send(node);
            return Ok(());
        }
        match node.tag.as_str() {
            "xmlstreamend" => return Err(SocketError::StreamEnd),
            "stream:error" => {
                let code = node.attr("code").or_else(|| node.children().first().map(|reason| reason.tag.as_str()));
                return Err(SocketError::StreamError(code.unwrap_or("unknown").to_owned()));
            }
            "failure" => return Err(SocketError::Failure(node.attr("reason").unwrap_or("500").to_owned())),
            "success" => {
                self.send_passive_active().await?;
                let lid = node.attr("lid").map(str::to_owned);
                return emit(events, Event::Connected { lid }).await;
            }
            _ => {}
        }
        if node.tag == "iq" && node.attr("type") == Some("set") {
            if let Some(pair_device) = node.child("pair-device") {
                let refs = pair_device
                    .children()
                    .iter()
                    .filter(|child| child.tag == "ref")
                    .filter_map(|child| child.content_bytes())
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    .collect();
                let id = node.attr("id").unwrap_or_default().to_owned();
                self.send_node(&Node::new("iq", &[("to", S_WHATSAPP_NET), ("type", "result"), ("id", &id)], Content::None))
                    .await?;
                self.qr = Some(QrRotation { refs, deadline: Instant::now(), shown: 0 });
                return self.rotate_qr(events).await;
            }
            if node.child("pair-success").is_some() {
                self.qr = None;
                let paired = pairing::configure_successful_pairing(&node, &self.creds)?;
                self.send_node(&paired.reply).await?;
                return emit(events, Event::Paired(paired)).await;
            }
        }
        emit(events, Event::Node(node)).await
    }

    async fn rotate_qr(&mut self, events: &mpsc::Sender<Event>) -> Result<(), SocketError> {
        let Some(rotation) = self.qr.as_mut() else {
            return Ok(());
        };
        let Some(reference) = rotation.refs.pop_front() else {
            return Err(SocketError::QrRefsExhausted);
        };
        rotation.deadline = Instant::now() + if rotation.shown == 0 { FIRST_QR_TTL } else { NEXT_QR_TTL };
        rotation.shown += 1;
        let qr = format!("{QR_PREFIX}{reference},{}", self.qr_keys);
        emit(events, Event::Qr(qr)).await
    }

    async fn send_passive_active(&mut self) -> Result<(), SocketError> {
        let id = self.next_tag();
        let active = Node::new(
            "iq",
            &[("id", &id), ("to", S_WHATSAPP_NET), ("xmlns", "passive"), ("type", "set")],
            Content::Nodes(vec![Node::new("active", &[], Content::None)]),
        );
        self.send_node(&active).await
    }

    async fn keepalive(&mut self) -> Result<(), SocketError> {
        if self.last_received.elapsed() > KEEPALIVE_INTERVAL + KEEPALIVE_GRACE {
            return Err(SocketError::ConnectionLost);
        }
        self.pending.retain(|_, reply| !reply.is_closed());
        let id = self.next_tag();
        let ping = Node::new(
            "iq",
            &[("id", &id), ("to", S_WHATSAPP_NET), ("type", "get"), ("xmlns", "w:p")],
            Content::Nodes(vec![Node::new("ping", &[], Content::None)]),
        );
        self.send_node(&ping).await
    }
}

async fn emit(events: &mpsc::Sender<Event>, event: Event) -> Result<(), SocketError> {
    events.send(event).await.map_err(|_| SocketError::Closed)
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
