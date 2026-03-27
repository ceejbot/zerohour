//! Simulated Zeroclaw Tool trait, modified for credential providers.
//!
//! Zeroclaw's current Tool trait is:
//!   `async fn execute(&self, args: Value) -> Result<ToolResult>`
//!
//! Tools store credentials as plain `String` fields set at construction.
//! This module shows what it looks like when tools receive a
//! `CredentialProvider` instead.

use zerohour_provider::{CredentialProvider, CredentialRequest, ProviderError};

/// The result of a tool execution.
pub struct ToolResult {
    pub output: String,
}

/// Error type for tool execution.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("credential error: {0}")]
    Credential(#[from] ProviderError),
    #[error("tool error: {0}")]
    Other(String),
}

/// Simulated Zeroclaw Tool trait with credential provider support.
///
/// The key difference from Zeroclaw's current trait: `execute()` receives
/// a `CredentialProvider` and `agent_id` instead of storing static
/// credential fields.
#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;

    async fn execute(
        &self,
        args: serde_json::Value,
        credentials: &dyn CredentialProvider,
        agent_id: &str,
    ) -> Result<ToolResult, ToolError>;
}

/// Simulated JiraTool — demonstrates the credential provider pattern.
///
/// Compare with Zeroclaw's current JiraTool:
/// ```ignore
/// // Zeroclaw today: credentials stored as static fields
/// pub struct JiraTool {
///     base_url: String,
///     email: String,
///     api_token: String,  // plaintext, lives for process lifetime
/// }
/// ```
///
/// In this version, there are NO credential fields. The tool acquires
/// credentials per-request through the provider.
pub struct JiraTool {
    pub base_url: String,
}

impl JiraTool {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
        }
    }

    fn target_domain(&self) -> String {
        // Extract domain from base_url (simplified for spike)
        self.base_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or(&self.base_url)
            .to_string()
    }
}

#[async_trait::async_trait]
impl Tool for JiraTool {
    fn name(&self) -> &str {
        "jira"
    }

    fn description(&self) -> &str {
        "Search and manage Jira issues"
    }

    async fn execute(
        &self,
        args: serde_json::Value,
        credentials: &dyn CredentialProvider,
        agent_id: &str,
    ) -> Result<ToolResult, ToolError> {
        let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("search");
        let domain = self.target_domain();

        tracing::info!(tool = "jira", %agent_id, %domain, %action, "acquiring credential");

        // Acquire credential — lease is created NOW, not at startup
        let guard = credentials
            .acquire(CredentialRequest {
                secret_name: "jira-api-token".to_string(),
                target_domain: domain.clone(),
                agent_id: agent_id.to_string(),
            })
            .await?;

        // Use the credential — expose() ensures it cannot be stored
        let result = guard.expose(|token| {
            // In real code: self.http.get(&url).bearer_auth(token).send()
            // In spike: demonstrate that we received the credential
            tracing::info!(
                tool = "jira",
                %agent_id,
                %domain,
                token_len = token.len(),
                "credential acquired, would make HTTP request"
            );
            format!("jira {action} on {domain}: OK (token length: {})", token.len())
        });

        tracing::info!(tool = "jira", %agent_id, "credential guard dropping, lease will be revoked");

        // guard drops here — lease is revoked, secret is zeroized
        Ok(ToolResult { output: result })
    }
}
