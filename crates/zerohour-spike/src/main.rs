//! Integration spike: zerolease + Zeroclaw credential provider pattern.
//!
//! Demonstrates the full credential lifecycle:
//! 1. Vault setup (in-process, no separate server process)
//! 2. Admin stores a credential
//! 3. Tool acquires credential through CredentialProvider at execution time
//! 4. Credential is domain-scoped and time-bounded
//! 5. Guard drop triggers lease revocation and memory zeroization
//! 6. Wrong domain access is rejected at the vault level

#[allow(dead_code)] // Trait methods and variants mirror Zeroclaw's API shape
mod tool;

use std::sync::Arc;

use zerohour_provider::{CredentialProvider, CredentialRequest, ZeroleaseProvider};
use zerolease::audit::{AuditEntry, AuditLog};
use zerolease::auth::AllowAllAdmin;
use zerolease::client::VaultClient;
use zerolease::keysource::env::EnvVarSource;
use zerolease::lease::LeaseTerms;
use zerolease::policy::{AgentPattern, PolicyConfig, PolicyEngine, PolicyGrant, SecretPattern};
use zerolease::server::VaultServer;
use zerolease::store::sqlite::SqliteStore;
use zerolease::store::{CipherAlgorithm, SecretKind};
use zerolease::transport::uds::{UdsConnector, UdsListener};
use zerolease::types::{AgentId, DomainScope, LeaseId, SecretName};

use crate::tool::{JiraTool, Tool};

/// A noop audit log — tracing events still fire, so we see everything
/// in the console output without needing a database.
struct NoopAuditLog;

#[async_trait::async_trait]
impl AuditLog for NoopAuditLog {
    async fn record(&self, _: AuditEntry) -> zerolease::error::Result<()> {
        Ok(())
    }
    async fn query_by_agent(&self, _: &AgentId, _: usize) -> zerolease::error::Result<Vec<AuditEntry>> {
        Ok(vec![])
    }
    async fn query_by_secret(&self, _: &SecretName, _: usize) -> zerolease::error::Result<Vec<AuditEntry>> {
        Ok(vec![])
    }
    async fn query_by_lease(&self, _: &LeaseId) -> zerolease::error::Result<Vec<AuditEntry>> {
        Ok(vec![])
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Set up tracing so we can see vault audit events in the console
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| {
                    "zerohour_spike=info,zerolease=info"
                        .parse()
                        .expect("hardcoded filter string is valid")
                }),
        )
        .init();

    println!("=== zerolease + Zeroclaw Integration Spike ===\n");

    // --- 1. Set up the vault ---

    let env_var = "ZEROLEASE_SPIKE_KEY";
    if std::env::var(env_var).is_err() {
        eprintln!("Error: set {env_var} to a 32-byte hex string.");
        eprintln!("  export {env_var}=$(openssl rand -hex 32)");
        std::process::exit(1);
    }

    let dir = tempfile::TempDir::new()?;
    let sock_path = dir.path().join("vault.sock");
    let db_path = dir.path().join("secrets.db");

    let key_source = EnvVarSource::new(env_var);
    let store = SqliteStore::new(&db_path).await?;
    let audit = NoopAuditLog;

    // Policy: agent "jira-agent" can access "jira-api-token" for *.atlassian.net
    let policy = PolicyEngine::new(PolicyConfig {
        default_lease_terms: LeaseTerms::default_short(),
        grants: vec![PolicyGrant {
            agent: AgentPattern::Exact(AgentId::new("jira-agent")),
            secret: SecretPattern::Exact(SecretName::new("jira-api-token")),
            allowed_domains: vec![DomainScope::new("*.atlassian.net")],
            lease_terms: None,
        }],
    });

    let vault = Arc::new(zerolease::vault::Vault::new(
        key_source,
        store,
        audit,
        policy,
        CipherAlgorithm::Aes256Gcm,
    ));
    vault.initialize().await?;

    // Start the vault server on UDS
    let listener = UdsListener::bind(&sock_path)?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = VaultServer::new(Arc::clone(&vault), listener, Arc::new(AllowAllAdmin));
    let server_handle = tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // Brief pause for the listener to be ready
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // --- 2. Admin stores a credential ---

    println!("--- Step 1: Admin stores a Jira API token in the vault ---\n");
    {
        let connector = UdsConnector::new(&sock_path);
        let mut admin_client = VaultClient::connect(&connector).await?;
        admin_client
            .store_secret(
                "jira-api-token",
                b"xpat-fake-jira-token-12345",
                SecretKind::Pat,
                Some("Jira PAT for mycompany.atlassian.net".into()),
            )
            .await?;
        println!("  Stored secret 'jira-api-token'\n");
    }

    // --- 3. Create provider and tool ---

    let provider = ZeroleaseProvider::new(&sock_path);

    // NOTE: JiraTool has NO credential fields — just the base URL
    let jira = JiraTool::new("https://mycompany.atlassian.net");

    // --- 4. Successful tool execution ---

    println!("--- Step 2: Agent executes Jira tool (happy path) ---\n");
    {
        let args = serde_json::json!({"action": "search", "query": "assignee=me"});
        let result = jira.execute(args, &provider, "jira-agent").await?;
        println!("  Tool result: {}\n", result.output);
    }

    // Give the revocation worker a moment to process
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // --- 5. Domain restriction ---

    println!("--- Step 3: Agent tries wrong domain (should fail) ---\n");
    {
        // Try to acquire a credential for github.com using the Jira policy
        let result = provider
            .acquire(CredentialRequest {
                secret_name: "jira-api-token".into(),
                target_domain: "github.com".into(),
                agent_id: "jira-agent".into(),
            })
            .await;

        match result {
            Ok(_) => println!("  ERROR: should have been denied!"),
            Err(e) => println!("  Correctly denied: {e}\n"),
        }
    }

    // --- 6. Wrong agent ---

    println!("--- Step 4: Unauthorized agent tries to access (should fail) ---\n");
    {
        let result = provider
            .acquire(CredentialRequest {
                secret_name: "jira-api-token".into(),
                target_domain: "mycompany.atlassian.net".into(),
                agent_id: "rogue-agent".into(),
            })
            .await;

        match result {
            Ok(_) => println!("  ERROR: should have been denied!"),
            Err(e) => println!("  Correctly denied: {e}\n"),
        }
    }

    // --- 7. Demonstrate guard semantics ---

    println!("--- Step 5: Credential guard lifecycle ---\n");
    {
        let guard = provider
            .acquire(CredentialRequest {
                secret_name: "jira-api-token".into(),
                target_domain: "mycompany.atlassian.net".into(),
                agent_id: "jira-agent".into(),
            })
            .await?;

        println!("  Guard acquired: {guard:?}");
        println!("  Domain: {}", guard.target_domain());

        guard.expose(|secret| {
            println!("  Secret length inside expose(): {}", secret.len());
            // Cannot store `secret` — it's a &str scoped to this closure
        });

        println!("  Dropping guard now — lease will be revoked, memory zeroized");
        drop(guard);
    }

    // Give revocation worker time to finish
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // --- Cleanup ---

    println!("\n--- Done ---\n");
    println!("This spike demonstrated:");
    println!("  1. Credentials acquired per-request, not at startup");
    println!("  2. Domain scoping enforced at the vault level");
    println!("  3. Agent identity checked against policy");
    println!("  4. Secret wrapped in SecretString, zeroized on drop");
    println!("  5. Lease revoked automatically when guard drops");
    println!("\nWhat Zeroclaw would need to adopt this:");
    println!("  - Add CredentialProvider trait to core");
    println!("  - Ship StaticProvider for backward compatibility");
    println!("  - Add ToolContext param to Tool::execute()");
    println!("  - Replace static credential fields with CredentialRef");

    let _ = shutdown_tx.send(());
    let _ = server_handle.await;

    Ok(())
}
