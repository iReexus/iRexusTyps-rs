use std::path::PathBuf;

use irexustyps::auth::Creds;
use irexustyps::payload::DEFAULT_WA_VERSION;
use irexustyps::socket::{Event, Socket, SocketError};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "session-rs".into())).join("creds.json");
    let print_qr = std::env::var_os("IREXUS_NO_QR_ART").is_none();
    let mut creds = Creds::load_or_generate(&session).await?;

    loop {
        let (socket, mut events) = Socket::connect(&creds, DEFAULT_WA_VERSION).await?;
        println!("noise handshake complete, {}", if creds.me.is_some() { "logging in" } else { "registering" });
        let mut reason = SocketError::Closed;
        while let Some(event) = events.recv().await {
            match event {
                Event::Qr(qr) if print_qr => println!("{}", QrCode::new(&qr)?.render::<Dense1x2>().quiet_zone(true).build()),
                Event::Qr(_) => println!("qr ref received"),
                Event::Paired(paired) => {
                    println!("paired as {} on {:?}", paired.me.id, paired.platform);
                    creds.me = Some(paired.me);
                    creds.account = Some(paired.account);
                    creds.platform = paired.platform;
                    creds.save(&session).await?;
                }
                Event::Connected { lid } => {
                    println!("connected");
                    if let Some(me) = creds.me.as_mut().filter(|me| lid.is_some() && me.lid != lid) {
                        me.lid = lid;
                        creds.save(&session).await?;
                    }
                }
                Event::Node(node) => println!("node <{}> {:?}", node.tag, node.attrs),
                Event::Closed(closed) => {
                    reason = closed;
                    break;
                }
            }
        }
        socket.close();
        if !reason.is_restart_required() {
            println!("closed: {reason}");
            return Ok(());
        }
        println!("server requested restart, reconnecting");
    }
}
