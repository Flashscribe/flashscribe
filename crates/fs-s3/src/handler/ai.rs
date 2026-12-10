//! AI features (I4): the language model client and the cost governor.
//!
//! **Model.** One OpenAI-compatible chat endpoint per server
//! (`/v1/chat/completions`: Ollama, llama.cpp, vLLM, TGI, or a hosted
//! API), set by `FLASHSCRIBE_LLM_ENDPOINT`, `FLASHSCRIBE_LLM_MODEL` and
//! `FLASHSCRIBE_LLM_TOKEN`. Tests and the simulator plug in their own
//! [`Llm`] ([`S3Service::with_llm`]). Without one, AI requests fail with
//! `AIUnavailable` and nothing is ever sent anywhere.
//!
//! **Cost governor.** Every model call is charged to a bucket, and a
//! bucket gets no model calls at all until it has a budget
//! (`ai/budget`: tokens per day, and at most per call). A call first
//! *reserves* its worst case (prompt estimate + `max_tokens`) against
//! today's budget, and is refused with `AIBudgetExceeded` (429) when that
//! would pass it; once answered, the reservation is settled to the tokens
//! the model reports (or released on failure). Each node keeps its own
//! usage record per bucket and day (`aiu/<bucket>/<day>/<node>`), and a
//! check sums every node's, so no update is lost; nodes reserving at the
//! same moment can together pass the budget by at most their in-flight
//! reservations.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use fs_core_io::Disk;

use super::S3Service;
use super::authz::Caller;
use crate::error::S3Error;

const BUDGET_PREFIX: &str = "aib/";
const USAGE_PREFIX: &str = "aiu/";
const DAY_MS: u64 = 86_400_000;
/// Longest prompt sent (characters); longer context is cut.
pub const MAX_PROMPT_CHARS: usize = 48_000;
/// Default answer length (tokens).
pub const DEFAULT_MAX_TOKENS: u32 = 512;

/// One chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// `system`, `user` or `assistant`.
    pub role: String,
    /// Text.
    pub content: String,
}

impl Message {
    /// A system message.
    pub fn system(c: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: c.into(),
        }
    }
    /// A user message.
    pub fn user(c: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: c.into(),
        }
    }
}

/// A chat completion request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRequest {
    /// The conversation.
    pub messages: Vec<Message>,
    /// Longest answer (tokens).
    pub max_tokens: u32,
    /// Ask for a JSON object.
    pub json: bool,
}

/// A model's answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChatResponse {
    /// The text.
    pub text: String,
    /// Tokens in the prompt, as the model counted them (0: unknown).
    pub prompt_tokens: u64,
    /// Tokens in the answer (0: unknown).
    pub completion_tokens: u64,
}

/// A boxed future.
pub type LlmFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<ChatResponse, String>> + Send>>;

/// A chat model.
pub trait Llm: Send + Sync {
    /// The model's name (recorded as edge provenance and in audit records).
    fn model(&self) -> String;
    /// Answers a request.
    fn complete(&self, req: ChatRequest) -> LlmFuture;
}

/// An OpenAI-compatible chat endpoint.
#[derive(Debug, Clone)]
pub struct HttpLlm {
    /// Base URL (without `/v1/...`).
    pub endpoint: String,
    /// Model name.
    pub model: String,
    /// Bearer token, if any.
    pub token: Option<String>,
}

impl Llm for HttpLlm {
    fn model(&self) -> String {
        self.model.clone()
    }

    fn complete(&self, req: ChatRequest) -> LlmFuture {
        let me = self.clone();
        Box::pin(fs_core_io::real::offload(move || me.call(&req)))
    }
}

impl HttpLlm {
    fn call(&self, req: &ChatRequest) -> Result<ChatResponse, String> {
        let url = format!(
            "{}/v1/chat/completions",
            self.endpoint.trim_end_matches('/')
        );
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(300))
            .build();
        let mut r = agent.post(&url).set("content-type", "application/json");
        if let Some(t) = &self.token {
            r = r.set("authorization", &format!("Bearer {t}"));
        }
        let mut body = json!({
            "model": self.model,
            "messages": req.messages,
            "max_tokens": req.max_tokens,
            "temperature": 0,
        });
        if req.json {
            body["response_format"] = json!({"type": "json_object"});
        }
        let resp: Value = r
            .send_string(&body.to_string())
            .map_err(|e| format!("language model {url}: {e}"))?
            .into_string()
            .map_err(|e| format!("language model {url}: {e}"))
            .and_then(|b| {
                serde_json::from_str(&b).map_err(|e| format!("language model {url}: {e}"))
            })?;
        let text = resp["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| format!("language model {url}: no answer in {resp}"))?
            .to_string();
        Ok(ChatResponse {
            text,
            prompt_tokens: resp["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
            completion_tokens: resp["usage"]["completion_tokens"].as_u64().unwrap_or(0),
        })
    }
}

/// A bucket's AI budget (`aib/<bucket>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    /// Tokens per (UTC) day, prompts and answers together.
    pub tokens_per_day: u64,
    /// Most tokens one call may reserve.
    pub max_tokens_per_call: u64,
}

/// One node's usage of a bucket's budget on one day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    /// Tokens used or reserved.
    pub tokens: u64,
    /// Calls made.
    pub calls: u64,
    /// Calls refused for the budget.
    pub refused: u64,
}

/// Tokens reserved for one call, to be settled.
#[derive(Debug)]
pub struct Reservation {
    bucket: String,
    day: u64,
    tokens: u64,
}

/// A rough token count for `chars` characters of text.
pub fn estimate_tokens(chars: usize) -> u64 {
    (chars as u64).div_ceil(4)
}

/// The node's AI state.
#[derive(Default)]
pub struct AiState {
    llm: std::sync::RwLock<Option<Arc<dyn Llm>>>,
    /// Serialises this node's reservations.
    usage: std::sync::Mutex<()>,
}

impl std::fmt::Debug for AiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiState").finish_non_exhaustive()
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Uses `llm` for AI requests (tests, the simulator, or a model other
    /// than the configured endpoint).
    pub fn with_llm(self, llm: Arc<dyn Llm>) -> Self {
        *self.ai.llm.write().unwrap_or_else(|e| e.into_inner()) = Some(llm);
        self
    }

    /// The model, if one is configured.
    pub(crate) fn llm(&self) -> Option<Arc<dyn Llm>> {
        if let Some(l) = self
            .ai
            .llm
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(l);
        }
        let endpoint = self.cfg.llm_endpoint.clone()?;
        let l: Arc<dyn Llm> = Arc::new(HttpLlm {
            endpoint,
            model: self
                .cfg
                .llm_model
                .clone()
                .unwrap_or_else(|| "default".into()),
            token: self.cfg.llm_token.clone(),
        });
        *self.ai.llm.write().unwrap_or_else(|e| e.into_inner()) = Some(l.clone());
        Some(l)
    }

    /// `bucket`'s AI budget, if any.
    pub fn ai_budget(&self, bucket: &str) -> Result<Option<Budget>, S3Error> {
        Ok(self
            .store
            .sys_get(&format!("{BUDGET_PREFIX}{bucket}"))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Sets (or with 0 tokens per day, removes) `bucket`'s AI budget.
    pub fn ai_set_budget(&self, bucket: &str, b: Budget) -> Result<(), S3Error> {
        self.store.head_bucket(bucket)?;
        let v = (b.tokens_per_day > 0).then(|| serde_json::to_string(&b).unwrap_or_default());
        self.store
            .sys_set(&format!("{BUDGET_PREFIX}{bucket}"), v.as_deref())?;
        Ok(())
    }

    fn ai_day(&self) -> u64 {
        self.now_ms() / DAY_MS
    }

    fn usage_name(&self, bucket: &str, day: u64) -> String {
        let node = if self.cfg.node.is_empty() {
            "local".to_string()
        } else {
            self.cfg.node.replace('/', "_")
        };
        format!("{USAGE_PREFIX}{bucket}/{day:08}/{node}")
    }

    /// Every node's usage of `bucket`'s budget on `day`, summed.
    pub fn ai_usage(&self, bucket: &str, day: Option<u64>) -> Result<Usage, S3Error> {
        let day = day.unwrap_or_else(|| self.ai_day());
        let mut total = Usage::default();
        for (_, v) in
            self.store
                .sys_scan(&format!("{USAGE_PREFIX}{bucket}/{day:08}/"), None, 10_000)?
        {
            if let Ok(u) = serde_json::from_str::<Usage>(&v) {
                total.tokens += u.tokens;
                total.calls += u.calls;
                total.refused += u.refused;
            }
        }
        Ok(total)
    }

    fn bump_usage(
        &self,
        bucket: &str,
        day: u64,
        f: impl FnOnce(&mut Usage),
    ) -> Result<(), S3Error> {
        let name = self.usage_name(bucket, day);
        let mut u: Usage = self
            .store
            .sys_get(&name)?
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default();
        f(&mut u);
        self.store
            .sys_set(&name, Some(&serde_json::to_string(&u).unwrap_or_default()))?;
        Ok(())
    }

    /// Reserves `tokens` of `bucket`'s budget for today.
    pub fn ai_reserve(&self, bucket: &str, tokens: u64) -> Result<Reservation, S3Error> {
        let budget = self.ai_budget(bucket)?.ok_or_else(|| {
            S3Error::ai_budget_exceeded().with_message(format!(
                "{bucket} has no AI budget: set one with `fsc ai budget ALIAS/{bucket} --tokens-per-day N`"
            ))
        })?;
        if tokens > budget.max_tokens_per_call {
            return Err(S3Error::ai_budget_exceeded().with_message(format!(
                "this call needs up to {tokens} tokens; {bucket} allows {} per call",
                budget.max_tokens_per_call
            )));
        }
        let _g = self.ai.usage.lock().unwrap_or_else(|e| e.into_inner());
        let day = self.ai_day();
        let used = self.ai_usage(bucket, Some(day))?;
        if used.tokens + tokens > budget.tokens_per_day {
            self.bump_usage(bucket, day, |u| u.refused += 1)?;
            return Err(S3Error::ai_budget_exceeded().with_message(format!(
                "{bucket} has used {} of its {} tokens today; this call needs up to {tokens}",
                used.tokens, budget.tokens_per_day
            )));
        }
        self.bump_usage(bucket, day, |u| {
            u.tokens += tokens;
            u.calls += 1;
        })?;
        Ok(Reservation {
            bucket: bucket.to_string(),
            day,
            tokens,
        })
    }

    /// Settles a reservation to the tokens actually used (0: released).
    pub fn ai_settle(&self, r: Reservation, used: u64) -> Result<(), S3Error> {
        let _g = self.ai.usage.lock().unwrap_or_else(|e| e.into_inner());
        self.bump_usage(&r.bucket, r.day, |u| {
            u.tokens = u.tokens.saturating_sub(r.tokens) + used;
        })
    }

    /// One model call charged to `bucket`: reserved, made, settled.
    pub async fn ai_complete(
        &self,
        bucket: &str,
        req: ChatRequest,
    ) -> Result<ChatResponse, S3Error> {
        let llm = self.llm().ok_or_else(S3Error::ai_unavailable)?;
        let chars: usize = req.messages.iter().map(|m| m.content.len()).sum();
        if chars > MAX_PROMPT_CHARS + 4096 {
            return Err(S3Error::invalid_argument("the prompt is too long"));
        }
        let worst = estimate_tokens(chars) + u64::from(req.max_tokens);
        let r = self.ai_reserve(bucket, worst)?;
        match llm.complete(req).await {
            Ok(resp) => {
                let used = match resp.prompt_tokens + resp.completion_tokens {
                    0 => worst,
                    n => n,
                };
                self.ai_settle(r, used)?;
                Ok(resp)
            }
            Err(e) => {
                self.ai_settle(r, 0)?;
                Err(S3Error::ai_unavailable().with_message(e))
            }
        }
    }

    /// AI admin: `ai/budget` (POST: bucket, tokensPerDay, maxTokensPerCall)
    /// and `ai/status` (GET: the model, and each bucket's budget and
    /// today's usage).
    pub(super) async fn ai_admin(
        &self,
        op: &str,
        post: bool,
        caller: &Caller,
        req: &Value,
        arg: &(dyn Fn(&str) -> Option<String> + Sync),
    ) -> Result<Value, S3Error> {
        let num = |name: &str| -> Option<u64> {
            req[name]
                .as_u64()
                .or_else(|| arg(name).and_then(|v| v.parse().ok()))
        };
        match (op, post) {
            ("ai/budget", true) => {
                let b = arg("bucket")
                    .or_else(|| req["bucket"].as_str().map(str::to_string))
                    .ok_or_else(|| S3Error::invalid_request("bucket is required"))?;
                self.may(caller, "s3:PutBucketAIConfiguration", &b)?;
                let per_day = num("tokensPerDay")
                    .ok_or_else(|| S3Error::invalid_argument("tokensPerDay is required"))?;
                let per_call = num("maxTokensPerCall").unwrap_or(per_day.min(32_000));
                let budget = Budget {
                    tokens_per_day: per_day,
                    max_tokens_per_call: per_call.min(per_day),
                };
                self.ai_set_budget(&b, budget)?;
                Ok(json!({"bucket": b, "budget": (per_day > 0).then_some(budget)}))
            }
            ("ai/status", false) => {
                let mut out = Vec::new();
                for (name, v) in self.store.sys_scan(BUDGET_PREFIX, None, 10_000)? {
                    let Some(b) = name.strip_prefix(BUDGET_PREFIX) else {
                        continue;
                    };
                    if arg("bucket").is_some_and(|x| x != b)
                        || self.may(caller, "s3:GetBucketAIConfiguration", b).is_err()
                    {
                        continue;
                    }
                    let budget: Option<Budget> = serde_json::from_str(&v).ok();
                    out.push(
                        json!({"bucket": b, "budget": budget, "today": self.ai_usage(b, None)?}),
                    );
                }
                Ok(json!({
                    "model": self.llm().map(|l| l.model()),
                    "buckets": out,
                }))
            }
            _ => Err(S3Error::invalid_request(format!(
                "unknown AI operation {op}"
            ))),
        }
    }
}
