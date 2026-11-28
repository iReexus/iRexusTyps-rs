use std::path::PathBuf;

use irexustyps::auth::Creds;
use irexustyps::payload::DEFAULT_WA_VERSION;
use irexustyps::socket::{Event, Socket};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "session-rs".into())).join("creds.json");
    let print_qr = std::env::var_os("IREXUS_NO_QR_ART").is_none();
    let creds = Creds::load_or_generate(&session).await?;
    let (socket, mut events) = Socket::connect(&creds, DEFAULT_WA_VERSION).await?;
    println!("noise handshake complete");

    while let Some(event) = events.recv().await {
        match event {
            Event::Qr(qr) if print_qr => println!("{}", QrCode::new(&qr)?.render::<Dense1x2>().quiet_zone(true).build()),
            Event::Qr(_) => println!("qr ref received"),
            Event::Node(node) => println!("node <{}> {:?}", node.tag, node.attrs),
            Event::Closed(reason) => {
                println!("closed: {reason}");
                break;
            }
        }
    }
    socket.close();
    Ok(())
}
