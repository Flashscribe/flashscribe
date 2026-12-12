//! `fsc mcp ALIAS`: the server's MCP endpoint over stdio.
//!
//! MCP clients that start a local command (Claude Desktop, Claude Code,
//! editors) talk newline-delimited JSON-RPC on its stdin and stdout. Each
//! message read is POSTed to the alias's `/flashscribe/mcp`, signed with
//! SigV4 as the alias's user, and the server's answer is written back as one
//! line. Nothing but JSON-RPC goes to stdout; diagnostics go to stderr.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

use crate::{Alias, api_response};

/// The server's MCP endpoint.
const PATH: &str = "/flashscribe/mcp";

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// What to write back for one line read: `None` when there is nothing to
/// answer (a notification, a blank line).
pub(crate) fn relay(a: &Alias, line: &str) -> Option<Value> {
    if line.trim().is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(error(&Value::Null, -32700, "parse error")),
    };
    // Requests carry an id: an error must answer them, or the client waits.
    let id = match &msg {
        Value::Object(o) if o.contains_key("method") => o.get("id").cloned(),
        _ => None,
    };
    match api_response(a, "POST", PATH, &[], Some(&msg)) {
        Ok(r) if r.status() == 202 => None,
        Ok(r) => {
            match r.into_string().map_err(|e| e.to_string()).and_then(|t| {
                serde_json::from_str::<Value>(&t).map_err(|e| format!("bad answer: {e}"))
            }) {
                Ok(v) => Some(v),
                Err(e) => id.map(|id| error(&id, -32603, &e)),
            }
        }
        Err(e) => {
            eprintln!("fsc mcp: {e}");
            id.map(|id| error(&id, -32603, &e))
        }
    }
}

/// Relays stdin to the server until stdin closes.
pub(crate) fn run(a: &Alias) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if let Some(out) = relay(a, &line) {
            let text = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            writeln!(stdout, "{text}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
