use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use irexustyps::client::{Client, ClientEvent};
use irexustyps::message::{IncomingMessage, OutgoingMedia};
use irexustyps::payload::DEFAULT_WA_VERSION;
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

const STATS_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default, Clone, Copy)]
struct Stats {
    process_cpu: f32,
    system_cpu: f32,
    process_memory: u64,
    system_used: u64,
    system_total: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).init();
    let session = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "session-rs".into()));
    let print_qr = std::env::var_os("IREXUS_NO_QR_ART").is_none();
    let stats = spawn_stats_sampler();
    let started = Instant::now();

    let (client, mut events, task) = Client::start(&session, DEFAULT_WA_VERSION).await?;
    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Qr(qr) if print_qr => println!("{}", QrCode::new(&qr)?.render::<Dense1x2>().quiet_zone(true).build()),
            ClientEvent::Qr(_) => println!("qr ref received"),
            ClientEvent::Paired(me) => println!("paired as {}", me.id),
            ClientEvent::Connected(me) => println!("connected as {}", me.id),
            ClientEvent::Message { message, received_at, decrypted_at } => {
                println!(
                    "message {} from {} in {}{}{}",
                    message.id,
                    message.sender,
                    message.chat,
                    if message.from_me { " (me)" } else { "" },
                    if message.offline { " (offline)" } else { "" },
                );
                let caption = message.message.image_message.as_ref().and_then(|image| image.caption.as_deref());
                if caption.is_some_and(|caption| caption.trim().eq_ignore_ascii_case(".echo")) && !message.offline {
                    let client = client.clone();
                    tokio::spawn(async move { echo_image(&client, &message).await });
                    continue;
                }
                let is_resp = message.text().is_some_and(|text| text.trim().eq_ignore_ascii_case(".resp"));
                if is_resp && !message.offline {
                    let (client, stats) = (client.clone(), Arc::clone(&stats));
                    tokio::spawn(async move { respond(&client, &message, received_at, decrypted_at, &stats, started).await });
                }
            }
            ClientEvent::HistorySync(history) => {
                println!("history sync type {:?} chunk {:?}: {} chats", history.sync_type, history.chunk_order, history.conversations.len())
            }
            ClientEvent::AppState(mutations) => {
                let collection = mutations.first().map_or("", |mutation| mutation.collection.as_str());
                let kinds: std::collections::BTreeMap<&str, usize> =
                    mutations.iter().fold(std::collections::BTreeMap::new(), |mut counts, mutation| {
                        *counts.entry(mutation.index.first().map_or("?", String::as_str)).or_default() += 1;
                        counts
                    });
                println!("app state {collection}: {} mutations {kinds:?}", mutations.len());
            }
            ClientEvent::Node(node) => println!("node <{}> {:?}", node.tag, node.attrs),
            ClientEvent::Call(call) => println!("call {} from {} ({})", call.id, call.from, call.status),
            ClientEvent::GroupParticipants(event) => {
                println!("group {} {:?}: {} participants", event.group, event.action, event.participants.len())
            }
            _ => {}
        }
    }
    task.await??;
    Ok(())
}

async fn respond(
    client: &Client,
    message: &IncomingMessage,
    received_at: Instant,
    decrypted_at: Instant,
    stats: &Mutex<Stats>,
    started: Instant,
) {
    let ping_started = Instant::now();
    let ping = client.ping().await.map_or_else(|error| format!("gagal ({error})"), |rtt| format!("{} ms", rtt.as_millis()));
    let ping_wait = ping_started.elapsed();
    let stats = *stats.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let uptime = started.elapsed().as_secs();
    let respond_ms = decrypted_at.elapsed().saturating_sub(ping_wait).as_secs_f64() * 1000.0;
    let pipeline_ms = received_at.elapsed().saturating_sub(ping_wait).as_secs_f64() * 1000.0;
    let text = [
        "iRexusTyps-rs (Rust)".to_owned(),
        format!("Respond time: {respond_ms:.2} ms"),
        format!("Pipeline (frame masuk + dekripsi): {pipeline_ms:.2} ms"),
        format!("Ping server WA: {ping}"),
        format!("CPU bot: {:.1}% | CPU sistem: {:.1}%", stats.process_cpu, stats.system_cpu),
        format!(
            "RAM bot: {} | RAM sistem: {} / {}",
            format_bytes(stats.process_memory),
            format_bytes(stats.system_used),
            format_bytes(stats.system_total)
        ),
        format!("Uptime: {}d {}h {}m {}s", uptime / 86400, uptime / 3600 % 24, uptime / 60 % 60, uptime % 60),
    ]
    .join("\n");
    match client.send_text(&message.chat, &text, Some(message)).await {
        Ok(id) => println!("replied {id} to {} in {respond_ms:.2} ms", message.chat),
        Err(error) => eprintln!("failed to reply: {error}"),
    }
}

async fn echo_image(client: &Client, message: &IncomingMessage) {
    let started = Instant::now();
    let (data, mimetype) = match client.download_media(&message.message).await {
        Ok(downloaded) => downloaded,
        Err(error) => return eprintln!("failed to download image: {error}"),
    };
    let downloaded_in = started.elapsed();
    let caption = format!("echo {} bytes, download {} ms", data.len(), downloaded_in.as_millis());
    let media = OutgoingMedia::Image { data, mimetype: mimetype.unwrap_or_else(|| "image/jpeg".into()), caption: Some(caption) };
    match client.send_media(&message.chat, media, Some(message)).await {
        Ok(id) => println!("echoed image {id} in {} ms", started.elapsed().as_millis()),
        Err(error) => eprintln!("failed to echo image: {error}"),
    }
}

fn spawn_stats_sampler() -> Arc<Mutex<Stats>> {
    let stats = Arc::new(Mutex::new(Stats::default()));
    let shared = Arc::clone(&stats);
    std::thread::spawn(move || {
        let pid = Pid::from_u32(std::process::id());
        let cores = std::thread::available_parallelism().map_or(1.0, |count| count.get() as f32);
        let mut system = match System::new() {
            Ok(system) => system,
            Err(error) => return eprintln!("system stats unavailable: {error}"),
        };
        loop {
            system.refresh_cpu_usage();
            system.refresh_memory();
            system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing().with_cpu().with_memory());
            let process = system.process(pid);
            *shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Stats {
                process_cpu: process.map_or(0.0, |process| process.cpu_usage() / cores),
                system_cpu: system.global_cpu_usage(),
                process_memory: process.map_or(0, sysinfo::Process::memory),
                system_used: system.used_memory(),
                system_total: system.total_memory(),
            };
            std::thread::sleep(STATS_INTERVAL);
        }
    });
    stats
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}
