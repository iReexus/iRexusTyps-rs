use crate::binary::Node;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant {
    pub jid: String,
    pub phone_number: Option<String>,
    pub lid: Option<String>,
    pub admin: Option<String>,
}

impl Participant {
    pub fn is_admin(&self) -> bool {
        self.admin.is_some()
    }

    pub fn matches(&self, jid: &str) -> bool {
        let user = |value: &str| crate::binary::jid::parse(value).map(|parts| (parts.user.to_owned(), parts.server.to_owned()));
        let Some(target) = user(jid) else { return false };
        [Some(self.jid.as_str()), self.phone_number.as_deref(), self.lid.as_deref()].into_iter().flatten().any(|candidate| user(candidate) == Some(target.clone()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct GroupMetadata {
    pub id: String,
    pub subject: String,
    pub owner: Option<String>,
    pub description: Option<String>,
    pub participants: Vec<Participant>,
    pub announce: bool,
    pub restrict: bool,
    pub addressing_mode: String,
    pub ephemeral: Option<u32>,
    pub created: Option<u64>,
}

impl GroupMetadata {
    pub fn participant(&self, jid: &str) -> Option<&Participant> {
        self.participants.iter().find(|participant| participant.matches(jid))
    }

    pub fn is_admin(&self, jid: &str) -> bool {
        self.participant(jid).is_some_and(Participant::is_admin)
    }
}

fn parse_participant(node: &Node) -> Option<Participant> {
    Some(Participant {
        jid: node.attr("jid")?.to_owned(),
        phone_number: node.attr("phone_number").map(str::to_owned),
        lid: node.attr("lid").map(str::to_owned),
        admin: node.attr("type").filter(|kind| matches!(*kind, "admin" | "superadmin")).map(str::to_owned),
    })
}

pub fn parse_metadata(response: &Node) -> Option<GroupMetadata> {
    let group = response.child("group")?;
    let id = group.attr("id")?;
    let id = if id.contains('@') { id.to_owned() } else { format!("{id}@g.us") };
    Some(GroupMetadata {
        id,
        subject: group.attr("subject").unwrap_or_default().to_owned(),
        owner: group.attr("creator").or_else(|| group.attr("s_o")).map(str::to_owned),
        description: group
            .child("description")
            .and_then(|description| description.child("body"))
            .and_then(Node::content_bytes)
            .map(|body| String::from_utf8_lossy(body).into_owned()),
        participants: group.children().iter().filter(|child| child.tag == "participant").filter_map(parse_participant).collect(),
        announce: group.child("announcement").is_some(),
        restrict: group.child("locked").is_some(),
        addressing_mode: group.attr("addressing_mode").unwrap_or("pn").to_owned(),
        ephemeral: group.child("ephemeral").and_then(|ephemeral| ephemeral.attr("expiration")).and_then(|value| value.parse().ok()),
        created: group.attr("creation").and_then(|value| value.parse().ok()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParticipantAction {
    Add,
    Remove,
    Promote,
    Demote,
    Leave,
}

impl ParticipantAction {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Promote => "promote",
            Self::Demote => "demote",
            Self::Leave => "leave",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        Some(match tag {
            "add" => Self::Add,
            "remove" => Self::Remove,
            "promote" => Self::Promote,
            "demote" => Self::Demote,
            "leave" => Self::Leave,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ParticipantResult {
    pub jid: String,
    pub status: String,
}

pub fn parse_participant_results(response: &Node, action: ParticipantAction) -> Vec<ParticipantResult> {
    response
        .child(action.tag())
        .map(Node::children)
        .unwrap_or_default()
        .iter()
        .filter(|child| child.tag == "participant")
        .filter_map(|participant| {
            Some(ParticipantResult {
                jid: participant.attr("jid")?.to_owned(),
                status: participant.attr("error").unwrap_or("200").to_owned(),
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct GroupParticipantsEvent {
    pub group: String,
    pub action: ParticipantAction,
    pub author: Option<String>,
    pub participants: Vec<Participant>,
}

pub fn parse_participants_notification(node: &Node) -> Vec<GroupParticipantsEvent> {
    if node.attr("type") != Some("w:gp2") {
        return Vec::new();
    }
    let Some(group) = node.attr("from") else { return Vec::new() };
    let author = node.attr("participant").map(str::to_owned);
    node.children()
        .iter()
        .filter_map(|child| {
            let action = ParticipantAction::from_tag(&child.tag)?;
            let mut participants: Vec<Participant> =
                child.children().iter().filter(|node| node.tag == "participant").filter_map(parse_participant).collect();
            if participants.is_empty()
                && let Some(author) = &author
            {
                participants.push(Participant { jid: author.clone(), phone_number: None, lid: None, admin: None });
            }
            Some(GroupParticipantsEvent { group: group.to_owned(), action, author: author.clone(), participants })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Content;

    fn participant(jid: &str, kind: Option<&str>) -> Node {
        let mut attrs = vec![("jid", jid)];
        if let Some(kind) = kind {
            attrs.push(("type", kind));
        }
        Node::new("participant", &attrs, Content::None)
    }

    #[test]
    fn parses_metadata_and_admins() {
        let response = Node::new(
            "iq",
            &[],
            Content::Nodes(vec![Node::new(
                "group",
                &[("id", "1203"), ("subject", "Gudang"), ("creator", "111@lid"), ("addressing_mode", "lid")],
                Content::Nodes(vec![
                    participant("111@lid", Some("superadmin")),
                    participant("222@lid", None),
                    Node::new("announcement", &[], Content::None),
                ]),
            )]),
        );
        let metadata = parse_metadata(&response).unwrap();
        assert_eq!((metadata.id.as_str(), metadata.subject.as_str(), metadata.announce), ("1203@g.us", "Gudang", true));
        assert!(metadata.is_admin("111:5@lid"));
        assert!(!metadata.is_admin("222@lid"));
        assert!(metadata.participant("333@lid").is_none());
    }

    #[test]
    fn parses_participant_notifications() {
        let node = Node::new(
            "notification",
            &[("from", "1203@g.us"), ("type", "w:gp2"), ("participant", "111@lid")],
            Content::Nodes(vec![
                Node::new("add", &[], Content::Nodes(vec![participant("222@lid", None)])),
                Node::new("leave", &[], Content::None),
            ]),
        );
        let events = parse_participants_notification(&node);
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].action, events[0].participants[0].jid.as_str()), (ParticipantAction::Add, "222@lid"));
        assert_eq!((events[1].action, events[1].participants[0].jid.as_str()), (ParticipantAction::Leave, "111@lid"));
    }
}
