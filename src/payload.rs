use md5::{Digest, Md5};
use prost::Message;

use crate::auth::Creds;
use crate::binary::jid;
use crate::proto::client_payload::{
    ConnectReason, ConnectType, DevicePairingRegistrationData, UserAgent, WebInfo, user_agent, web_info,
};
use crate::proto::{ClientPayload, DeviceProps, device_props};

pub const DEFAULT_WA_VERSION: [u32; 3] = [2, 3000, 1043857760];
pub const BROWSER_OS: &str = "Mac OS";
pub const COMPANION_PLATFORM_ID: &str = "1";
const COUNTRY_CODE: &str = "US";

fn base_payload(version: [u32; 3]) -> ClientPayload {
    ClientPayload {
        connect_type: Some(ConnectType::WifiUnknown as i32),
        connect_reason: Some(ConnectReason::UserActivated as i32),
        user_agent: Some(UserAgent {
            platform: Some(user_agent::Platform::Web as i32),
            app_version: Some(user_agent::AppVersion {
                primary: Some(version[0]),
                secondary: Some(version[1]),
                tertiary: Some(version[2]),
                ..Default::default()
            }),
            mcc: Some("000".into()),
            mnc: Some("000".into()),
            os_version: Some("0.1".into()),
            device: Some("Desktop".into()),
            os_build_number: Some("0.1".into()),
            release_channel: Some(user_agent::ReleaseChannel::Release as i32),
            locale_language_iso6391: Some("en".into()),
            locale_country_iso31661_alpha2: Some(COUNTRY_CODE.into()),
            ..Default::default()
        }),
        web_info: Some(WebInfo {
            web_sub_platform: Some(web_info::WebSubPlatform::WebBrowser as i32),
            ..Default::default()
        }),
        ..Default::default()
    }
}

pub fn registration_payload(creds: &Creds, version: [u32; 3]) -> ClientPayload {
    let version_text = version.map(|part| part.to_string()).join(".");
    let device_props = DeviceProps {
        os: Some(BROWSER_OS.into()),
        version: Some(device_props::AppVersion {
            primary: Some(10),
            secondary: Some(15),
            tertiary: Some(7),
            ..Default::default()
        }),
        platform_type: Some(device_props::PlatformType::Chrome as i32),
        require_full_sync: Some(false),
        history_sync_config: Some(device_props::HistorySyncConfig {
            storage_quota_mb: Some(10240),
            inline_initial_payload_in_e2_ee_msg: Some(true),
            support_call_log_history: Some(false),
            support_bot_user_agent_chat_history: Some(true),
            support_cag_reactions_and_polls: Some(true),
            support_biz_hosted_msg: Some(true),
            support_recent_sync_chunk_message_count_tuning: Some(true),
            support_hosted_group_msg: Some(true),
            support_fbid_bot_chat_history: Some(true),
            support_message_association: Some(true),
            support_group_history: Some(false),
            ..Default::default()
        }),
    };

    ClientPayload {
        passive: Some(false),
        pull: Some(false),
        device_pairing_data: Some(DevicePairingRegistrationData {
            e_regid: Some(u32::from(creds.registration_id).to_be_bytes().to_vec()),
            e_keytype: Some(vec![5]),
            e_ident: Some(creds.signed_identity_key.public.to_vec()),
            e_skey_id: Some(creds.signed_pre_key.key_id.to_be_bytes()[1..].to_vec()),
            e_skey_val: Some(creds.signed_pre_key.key_pair.public.to_vec()),
            e_skey_sig: Some(creds.signed_pre_key.signature.to_vec()),
            build_hash: Some(Md5::digest(version_text.as_bytes()).to_vec()),
            device_props: Some(device_props.encode_to_vec()),
        }),
        ..base_payload(version)
    }
}

pub fn login_payload(me_jid: &str, version: [u32; 3]) -> Option<ClientPayload> {
    let parts = jid::parse(me_jid)?;
    Some(ClientPayload {
        passive: Some(true),
        pull: Some(true),
        username: Some(parts.user.parse().ok()?),
        device: parts.device,
        lid_db_migrated: Some(false),
        ..base_payload(version)
    })
}
