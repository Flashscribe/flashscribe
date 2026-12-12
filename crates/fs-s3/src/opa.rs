//! Access decisions by an Open Policy Agent instead of IAM policies.
//!
//! For each request by an IAM user, service account or temporary identity
//! (not the root user), the agent is asked with
//! `POST <url> {"input": {"account", "groups", "action", "bucket", "object",
//! "conditions", "owner", "claims"}}` and must answer `{"result": true}` or
//! `{"result": {"allow": true}}`. Anything else, or no answer, means no:
//! the request is then allowed only by a bucket policy or ACL.

use serde_json::Value;

/// An agent.
pub struct Opa {
    url: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Opa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Opa({})", self.url)
    }
}

/// Reads a decision from an answer.
fn decision(v: &Value) -> bool {
    match &v["result"] {
        Value::Bool(b) => *b,
        r => r["allow"].as_bool().unwrap_or(false),
    }
}

impl Opa {
    /// An agent at `url` (the decision's full URL, e.g.
    /// `http://opa:8181/v1/data/flashscribe/authz/allow`), with an optional
    /// bearer token.
    pub fn new(url: &str, token: Option<String>, agent: ureq::Agent) -> Self {
        Self {
            url: url.to_string(),
            token: token.filter(|t| !t.is_empty()),
            agent,
        }
    }

    /// The decision URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the agent allows `input`.
    pub fn allows(&self, input: &Value) -> Result<bool, String> {
        let body = serde_json::json!({ "input": input }).to_string();
        crate::kms::blocking(|| {
            let mut r = self
                .agent
                .post(&self.url)
                .set("content-type", "application/json");
            if let Some(t) = &self.token {
                r = r.set("authorization", &format!("Bearer {t}"));
            }
            let text = r
                .send_string(&body)
                .map_err(|e| format!("{}: {e}", self.url))?
                .into_string()
                .map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.url))?;
            Ok(decision(&v))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_answer_shapes() {
        assert!(decision(&serde_json::json!({"result": true})));
        assert!(decision(&serde_json::json!({"result": {"allow": true}})));
        assert!(!decision(&serde_json::json!({"result": {"allow": false}})));
        assert!(!decision(&serde_json::json!({})));
        assert!(!decision(&serde_json::json!({"result": "yes"})));
    }
}
