//! Object Lambda webhooks (MinIO's `MINIO_LAMBDA_WEBHOOK_*_<ID>`): a GET
//! with `lambdaArn=arn:minio:s3-object-lambda::<ID>:webhook` is answered by
//! the webhook, which fetches the original object through a presigned URL
//! and returns the transformed content.

use serde_json::Value;

/// A configured webhook.
pub struct Lambda {
    /// The function's name (`<ID>`).
    pub name: String,
    endpoint: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl std::fmt::Debug for Lambda {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lambda({} at {})", self.name, self.endpoint)
    }
}

/// What the webhook answered (status, headers, and the body still to read).
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// Response headers (lowercased names).
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Box<dyn std::io::Read + Send>,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Answer({})", self.status)
    }
}

impl Lambda {
    /// A webhook `name` at `endpoint`, with an optional bearer token; the
    /// agent carries any TLS settings (CA, client certificate).
    pub fn new(name: &str, endpoint: &str, token: Option<String>, agent: ureq::Agent) -> Self {
        Self {
            name: name.to_string(),
            endpoint: endpoint.to_string(),
            token: token.filter(|t| !t.is_empty()),
            agent,
        }
    }

    /// The ARN clients name it by.
    pub fn arn(&self) -> String {
        format!("arn:minio:s3-object-lambda::{}:webhook", self.name)
    }

    /// Posts `event`; blocking.
    pub fn call(&self, event: &Value) -> Result<Answer, String> {
        let mut r = self
            .agent
            .post(&self.endpoint)
            .set("content-type", "application/json");
        if let Some(t) = &self.token {
            r = r.set("authorization", &format!("Bearer {t}"));
        }
        let resp = match r.send_string(&event.to_string()) {
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
            Err(e) => return Err(format!("Object Lambda {}: {e}", self.name)),
        };
        let status = resp.status();
        let headers = resp
            .headers_names()
            .into_iter()
            .filter_map(|n| {
                let v = resp.header(&n)?.to_string();
                Some((n.to_ascii_lowercase(), v))
            })
            .collect();
        Ok(Answer {
            status,
            headers,
            body: Box::new(resp.into_reader()),
        })
    }
}
