pub const S_WHATSAPP_NET: &str = "@s.whatsapp.net";

pub const DOMAIN_WHATSAPP: u8 = 0;
pub const DOMAIN_LID: u8 = 1;
pub const DOMAIN_HOSTED: u8 = 128;
pub const DOMAIN_HOSTED_LID: u8 = 129;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JidParts<'a> {
    pub user: &'a str,
    pub server: &'a str,
    pub domain_type: u8,
    pub device: Option<u32>,
}

pub fn parse(jid: &str) -> Option<JidParts<'_>> {
    let (user_combined, server) = jid.split_once('@')?;
    let mut device_split = user_combined.split(':');
    let user_agent = device_split.next().unwrap_or_default();
    let device = device_split.next().filter(|value| !value.is_empty());
    let mut agent_split = user_agent.split('_');
    let user = agent_split.next().unwrap_or_default();
    let agent = agent_split.next().filter(|value| !value.is_empty());

    let domain_type = match server {
        "lid" => DOMAIN_LID,
        "hosted" => DOMAIN_HOSTED,
        "hosted.lid" => DOMAIN_HOSTED_LID,
        _ => agent.map_or(DOMAIN_WHATSAPP, |value| leading_integer(value) as u8),
    };

    Some(JidParts {
        user,
        server,
        domain_type,
        device: device.map(|value| value.parse().unwrap_or(0)),
    })
}

pub fn server_for_domain(domain_type: u8) -> &'static str {
    match domain_type {
        DOMAIN_LID => "lid",
        DOMAIN_HOSTED => "hosted",
        DOMAIN_HOSTED_LID => "hosted.lid",
        _ => "s.whatsapp.net",
    }
}

pub fn format(user: &str, server: &str, device: Option<u32>) -> String {
    match device.filter(|&value| value != 0) {
        Some(device) => format!("{user}:{device}@{server}"),
        None => format!("{user}@{server}"),
    }
}

fn leading_integer(value: &str) -> u32 {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    value[..digits].parse().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_device_agent_and_domain() {
        let parts = parse("6281234567890:12@s.whatsapp.net").unwrap();
        assert_eq!((parts.user, parts.device, parts.domain_type), ("6281234567890", Some(12), DOMAIN_WHATSAPP));

        let parts = parse("123_1:2@s.whatsapp.net").unwrap();
        assert_eq!((parts.user, parts.domain_type), ("123", DOMAIN_LID));

        let parts = parse("100223665848363@lid").unwrap();
        assert_eq!((parts.device, parts.domain_type), (None, DOMAIN_LID));

        assert!(parse("no-at-sign").is_none());
        assert_eq!(format("1", "lid", Some(0)), "1@lid");
    }
}
