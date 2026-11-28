use std::path::PathBuf;

use irexustyps::client::{self, ClientEvent};
use irexustyps::payload::DEFAULT_WA_VERSION;
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).init();
    let session = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "session-rs".into()));
    let print_qr = std::env::var_os("IREXUS_NO_QR_ART").is_none();

    let (events_tx, mut events) = mpsc::channel(256);
    let client = tokio::spawn(async move { client::run(&session, DEFAULT_WA_VERSION, events_tx).await });

    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Qr(qr) if print_qr => println!("{}", QrCode::new(&qr)?.render::<Dense1x2>().quiet_zone(true).build()),
            ClientEvent::Qr(_) => println!("qr ref received"),
            ClientEvent::Paired(me) => println!("paired as {}", me.id),
            ClientEvent::Connected(me) => println!("connected as {} lid {:?}", me.id, me.lid),
            ClientEvent::Node(node) => println!("node <{}> {:?}", node.tag, node.attrs),
        }
    }
    client.await??;
    Ok(())
}
