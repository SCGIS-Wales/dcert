//! dcert-mcp: Model Context Protocol server exposing the dcert CLI.
//!
//! The binary is a thin supervisor around the `dcert` CLI: every tool call
//! validates its parameters, runs `dcert` as a bounded subprocess and returns
//! its output. Two transports are supported: stdio (default) and streamable
//! HTTP with OIDC or static token authentication.

use clap::Parser;
use rmcp::ServiceExt;
use std::time::Duration;

/// dcert-mcp: MCP server for TLS certificate analysis.
#[derive(Parser, Debug)]
#[command(name = "dcert-mcp")]
#[command(about = MCP_DESCRIPTION)]
#[command(version = dcert_mcp_version())]
#[command(long_version = dcert_mcp_long_version())]
struct McpCli {
    /// Subprocess timeout in seconds (max time for a single dcert invocation)
    #[arg(long, env = "DCERT_MCP_TIMEOUT", default_value_t = DEFAULT_SUBPROCESS_TIMEOUT,
          value_parser = clap::value_parser!(u64).range(dcert::limits::SUBPROCESS_TIMEOUT_RANGE))]
    timeout: u64,

    /// Connection timeout in seconds passed to the dcert subprocess (TCP connect timeout)
    #[arg(long, env = "DCERT_MCP_CONNECTION_TIMEOUT", default_value_t = DEFAULT_CONNECTION_TIMEOUT,
          value_parser = clap::value_parser!(u64).range(dcert::limits::TIMEOUT_RANGE))]
    connection_timeout: u64,

    /// Read timeout in seconds passed to the dcert subprocess (time to wait for server response)
    #[arg(long, env = "DCERT_MCP_READ_TIMEOUT", default_value_t = DEFAULT_READ_TIMEOUT,
          value_parser = clap::value_parser!(u64).range(dcert::limits::READ_TIMEOUT_RANGE))]
    read_timeout: u64,

    /// Transport mode: "stdio" (default) or "http"
    #[arg(long, env = "DCERT_MCP_MODE", default_value = "stdio", value_parser = ["stdio", "http"])]
    mode: String,

    /// HTTP bind address (http mode only). Defaults to loopback; binding a
    /// non-loopback address such as 0.0.0.0:3000 requires authentication
    /// (DCERT_MCP_OIDC_ISSUER or DCERT_MCP_AUTH_TOKEN) or DCERT_MCP_ALLOW_INSECURE=1
    #[arg(long, env = "DCERT_MCP_ADDR", default_value = "127.0.0.1:3000")]
    addr: String,
}

mod cliargs;
mod config;
mod exec;
mod http;
mod params;
mod params_vault;
#[cfg(test)]
mod parity_tests;
mod security;
#[cfg(test)]
mod tests;
mod tools;
mod validate;

use crate::config::{
    DEFAULT_CONNECTION_TIMEOUT, DEFAULT_READ_TIMEOUT, DEFAULT_SUBPROCESS_TIMEOUT, MCP_DESCRIPTION, McpConfig,
    McpProxyInfo, dcert_mcp_long_version, dcert_mcp_version, destination_policy_from_env, find_dcert_binary,
    log_startup_diagnostics,
};
use crate::tools::DcertMcpServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = McpCli::parse();
    config::check_tool_flags()?;

    let config = McpConfig {
        subprocess_timeout: Duration::from_secs(cli.timeout),
        connection_timeout: cli.connection_timeout,
        read_timeout: cli.read_timeout,
        dcert_binary: find_dcert_binary(),
        proxy_config: McpProxyInfo::from_env(),
        destinations: destination_policy_from_env(cli.mode == "http")?,
    };

    match cli.mode.as_str() {
        "http" => http::run_http_mode(config, &cli.addr).await,
        _ => run_stdio_mode(config).await,
    }
}

/// Run in stdio mode (the default).
///
/// Diagnostics and tracing both go to stderr: stdout carries the MCP protocol.
/// A SIGINT or SIGTERM cancels the service so in-flight subprocesses are not
/// orphaned.
async fn run_stdio_mode(config: McpConfig) -> Result<(), Box<dyn std::error::Error>> {
    // Structured logs go to stderr so `tracing` output from the security and
    // Vault paths is visible in stdio mode too, instead of being discarded.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    log_startup_diagnostics(&config);

    let server = DcertMcpServer::new(config);
    let service = server.serve(rmcp::transport::io::stdio()).await?;
    let quit = service.cancellation_token();
    tokio::spawn(async move {
        http::wait_for_shutdown_signal().await;
        quit.cancel();
    });
    service.waiting().await?;
    Ok(())
}
