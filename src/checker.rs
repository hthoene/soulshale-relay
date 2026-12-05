//! The external check of new own names (`names.check`): Jev, any HTTP service or a program.
//! Only the requested name is sent, never keys or addresses. Answers are cached; a failing
//! or slow service is handled as `names.check.on-error` says.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::{CheckService, NameCheck, OnError};
use crate::limits::lock;

/// Answers kept at most (the cache is emptied when full).
const CACHE_SIZE: usize = 10_000;

/// The question Jev answers about a name.
const JEV_QUESTION: &str = "This is the name of a Minecraft server that players see in its address. \
Is it problematic: offensive, a slur, hateful, sexual, harassing, or does it impersonate staff, \
an official service or a well-known brand?";

/// Cached answers.
#[derive(Debug, Default)]
pub struct Checker {
    cache: Mutex<HashMap<String, (bool, Instant)>>,
}

impl Checker {
    /// Whether the service allows `name`: `Ok(true)` allowed, `Ok(false)` refused, `Err` when
    /// the service could not answer and `on-error` is `deny`.
    pub async fn allows(&self, config: &NameCheck, name: &str) -> Result<bool, String> {
        if config.service == CheckService::Off {
            return Ok(true);
        }
        let ttl = Duration::from_secs(config.cache_minutes.saturating_mul(60));
        if let Some(&(allowed, at)) = lock(&self.cache).get(name)
            && at.elapsed() < ttl
        {
            return Ok(allowed);
        }
        let timeout = Duration::from_millis(config.timeout_ms);
        let answer = tokio::time::timeout(timeout, ask(config, name))
            .await
            .unwrap_or_else(|_| Err("timed out".into()));
        match answer {
            Ok(allowed) => {
                let mut cache = lock(&self.cache);
                if cache.len() >= CACHE_SIZE {
                    cache.clear();
                }
                cache.insert(name.to_owned(), (allowed, Instant::now()));
                if !allowed {
                    log::info!("Name check refused {name}");
                }
                Ok(allowed)
            }
            Err(e) => {
                log::warn!("Name check of {name} failed: {e}");
                match config.on_error {
                    OnError::Allow => Ok(true),
                    OnError::Deny => Err(e),
                }
            }
        }
    }

    /// Forgets the cached answers (after a configuration change).
    pub fn clear(&self) {
        lock(&self.cache).clear();
    }
}

async fn ask(config: &NameCheck, name: &str) -> Result<bool, String> {
    match config.service {
        CheckService::Off => Ok(true),
        CheckService::Jev => {
            let body = serde_json::json!({
                "model": config.model,
                "state": name,
                "questions": {
                    "problematic": {
                        "type": "noul",
                        "instructions": JEV_QUESTION,
                        "criteria": {
                            "true": "The name is offensive, hateful, sexual, harassing or impersonating.",
                            "false": "The name is harmless."
                        }
                    }
                }
            });
            let answer = post(config, &body).await?;
            let p = answer
                .pointer("/answers/problematic/noul")
                .and_then(serde_json::Value::as_f64)
                .ok_or("no answers.problematic.noul in the answer")?;
            Ok(p < config.threshold)
        }
        CheckService::Http => {
            let answer = post(config, &serde_json::json!({ "name": name })).await?;
            answer
                .get("allow")
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| "no boolean \"allow\" in the answer".into())
        }
        CheckService::Command => {
            let (program, args) = config.command.split_first().ok_or("no program")?;
            let status = tokio::process::Command::new(program)
                .args(args)
                .arg(name)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .kill_on_drop(true)
                .status()
                .await
                .map_err(|e| format!("{program}: {e}"))?;
            match status.code() {
                Some(0) => Ok(true),
                Some(1) => Ok(false),
                _ => Err(format!("{program} ended with {status}")),
            }
        }
    }
}

async fn post(config: &NameCheck, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let url = crate::httpc::Url::parse(&config.url).ok_or("bad url")?;
    let key = std::env::var(&config.api_key_env)
        .ok()
        .filter(|k| !k.is_empty());
    let (status, answer) = crate::httpc::post_json(&url, key.as_deref(), &body.to_string())
        .await
        .map_err(|e| e.to_string())?;
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    serde_json::from_slice(&answer).map_err(|e| format!("bad JSON: {e}"))
}
