use centaur_session_core::SessionExecution;
use centaur_session_sqlx::{PgSessionStore, RecoveryMessage, SessionStoreError};
use serde_json::{Value, json};

const MAX_MESSAGES: usize = 24;
const MAX_MESSAGE_CHARS: usize = 2_000;
const MAX_PREAMBLE_CHARS: usize = 12_000;
const INTRO: &str = "The previous sandbox has ended. This turn is running in a fresh replacement \
    sandbox, so local workspace files and unpushed git branches from the previous sandbox were reset. \
    Use this recent conversation for context:\n";
const END: &str = "\nEnd of recovered conversation. Continue with the current request.";

pub(crate) async fn hydrate(
    store: &PgSessionStore,
    execution: &SessionExecution,
    input_lines: &mut [String],
) -> Result<(), SessionStoreError> {
    // The sandbox-backed harnesses all consume the blocks protocol, including
    // the adapters that speak JSON-RPC to the underlying harness.
    let Some((line, mut turn)) = input_lines.iter_mut().find_map(|line| {
        let value: Value = serde_json::from_str(line).ok()?;
        (value["type"] == "user").then_some((line, value))
    }) else {
        return Ok(());
    };
    let messages = store
        .list_recovery_messages(execution, (2 * MAX_MESSAGES + 1) as i64)
        .await?;
    let Some(note) = preamble(&messages, &turn, execution.idempotency_key.as_deref()) else {
        return Ok(());
    };

    let content_path = content_path(&turn);
    let content = match turn.pointer_mut(content_path) {
        None | Some(Value::Null) => {
            turn["text"] = json!("continue");
            &mut turn["text"]
        }
        Some(content) => content,
    };
    match content {
        Value::Array(parts) => parts.insert(0, json!({"type": "text", "text": note})),
        Value::String(text) => text.insert_str(0, &format!("{note}\n\n")),
        _ => return Ok(()),
    }
    *line = turn.to_string();
    Ok(())
}

fn content_path(turn: &Value) -> &'static str {
    for path in ["/message/content", "/content"] {
        if turn.pointer(path).is_some_and(|content| !content.is_null()) {
            return path;
        }
    }
    "/text"
}

fn preamble(
    messages: &[RecoveryMessage],
    turn: &Value,
    idempotency_key: Option<&str>,
) -> Option<String> {
    let current_ids = [
        turn["client_user_message_id"].as_str(),
        turn["message"]["id"].as_str(),
        idempotency_key,
    ];
    let identified = |message: &RecoveryMessage| {
        message.role == "user"
            && current_ids.into_iter().flatten().any(|id| {
                message.message_id.as_deref() == Some(id)
                    || message.client_message_id.as_deref() == Some(id)
            })
    };
    // Older clients such as the session CLI append without a client message
    // ID. Only suppress the newest user row, and only for an exact text match.
    let anonymous_current = (!messages.iter().any(identified))
        .then(|| messages.iter().position(|message| message.role == "user"))
        .flatten()
        .filter(|index| {
            let message = &messages[*index];
            message.client_message_id.is_none()
                && turn.pointer(content_path(turn)).is_some_and(|content| {
                    let mut text = text_parts(content).peekable();
                    text.peek().is_some() && text.eq(text_parts(&message.parts))
                })
        });

    let mut lines = Vec::new();
    let mut remaining = MAX_PREAMBLE_CHARS - INTRO.len() - END.len();
    for (index, message) in messages.iter().enumerate() {
        if Some(index) == anonymous_current || identified(message) {
            continue;
        }
        if message.message_id.is_none()
            && messages.iter().any(|stored| {
                stored.message_id.is_some()
                    && stored.role == "assistant"
                    && text_parts(&stored.parts).eq(text_parts(&message.parts))
            })
        {
            continue;
        }
        let mut parts = text_parts(&message.parts).peekable();
        if parts.peek().is_none() {
            continue;
        }
        let role = if message.role == "user" {
            "User"
        } else {
            "Assistant"
        };
        let prefix = format!("[{role}] ");
        let Some(budget) = remaining
            .checked_sub(prefix.len() + 1)
            .filter(|left| *left > 0)
        else {
            break;
        };
        let limit = budget.min(MAX_MESSAGE_CHARS);
        let mut chars = parts
            .enumerate()
            .flat_map(|(index, text)| (index > 0).then_some('\n').into_iter().chain(text.chars()));
        let mut body: String = chars.by_ref().take(limit).collect();
        if chars.next().is_some() {
            body.pop();
            body.truncate(body.trim_end().len());
            body.push('…');
        } else {
            body.truncate(body.trim_end().len());
        }
        remaining = budget - body.chars().count();
        lines.push(format!("{prefix}{body}"));
        if lines.len() == MAX_MESSAGES {
            break;
        }
    }
    if lines.is_empty() {
        return None;
    }
    lines.reverse();
    Some(format!("{INTRO}{}{END}", lines.join("\n")))
}

fn text_parts(parts: &Value) -> impl Iterator<Item = &str> {
    let parts = parts
        .as_array()
        .map_or_else(|| std::slice::from_ref(parts), Vec::as_slice);
    parts
        .iter()
        .filter_map(|part| {
            part.as_str().or_else(|| {
                (part["type"] == "text")
                    .then(|| part["text"].as_str())
                    .flatten()
            })
        })
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(role: &str, parts: Value) -> RecoveryMessage {
        RecoveryMessage {
            message_id: Some("msg".to_owned()),
            client_message_id: None,
            role: role.to_owned(),
            parts,
        }
    }

    #[test]
    fn excludes_the_anonymous_current_message_and_skips_empty_or_non_text_parts() {
        let current = json!({"type": "user", "text": "The current request"});
        let messages = [
            message(
                "user",
                json!([{"type": "text", "text": "The current request"}]),
            ),
            message(
                "assistant",
                json!([{"type": "text", "text": "  "}, {"type":"image", "url":"ignored"}]),
            ),
            message("assistant", json!([{"type":"text", "text":"Prior answer"}])),
            message("user", json!([{"type":"text", "text":"Prior question"}])),
        ];
        assert!(preamble(&messages[..1], &current, None).is_none());
        let note = preamble(&messages, &current, None).unwrap();
        assert!(note.contains("[User] Prior question\n[Assistant] Prior answer"));
        assert!(!note.contains("The current request"));
        assert!(!note.contains("ignored"));
    }

    #[test]
    fn keeps_only_the_most_recent_messages_with_a_unicode_character_budget() {
        let turn = json!({"type": "user", "text": "current"});
        let short: Vec<_> = (0..MAX_MESSAGES + 5)
            .map(|index| message("assistant", json!(format!("message-{index}"))))
            .collect();
        let note = preamble(&short, &turn, None).unwrap();
        assert_eq!(note.matches("[Assistant] ").count(), MAX_MESSAGES);
        assert!(note.contains("message-23\n"));
        assert!(!note.contains("message-24\n"));

        let long: Vec<_> = (0..MAX_MESSAGES)
            .map(|_| message("assistant", json!("🦀".repeat(MAX_MESSAGE_CHARS + 2))))
            .collect();
        let note = preamble(&long, &turn, None).unwrap();
        assert_eq!(note.chars().count(), MAX_PREAMBLE_CHARS - 1);
        assert!(note.lines().any(|line| line.ends_with('…')));
        assert!(
            note.lines()
                .filter_map(|line| line.strip_prefix("[Assistant] "))
                .all(|body| body.chars().count() <= MAX_MESSAGE_CHARS)
        );
    }
}
