use std::path::Path;

use irexustyps::client::{Client, ClientEvent};
use irexustyps::payload::DEFAULT_WA_VERSION;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (client, mut events, task) = Client::start(Path::new("session"), DEFAULT_WA_VERSION).await?;
    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Qr(qr) => println!("scan this QR with WhatsApp > Linked devices: {qr}"),
            ClientEvent::Connected(me) => println!("connected as {}", me.id),
            ClientEvent::Message { message, .. } if message.text() == Some("!ping") => {
                client.send_text(&message.chat, "pong", Some(&message)).await?;
            }
            _ => {}
        }
    }
    task.await??;
    Ok(())
}
