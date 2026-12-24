use gtc_gate::GtcGateService;
use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use tonic::transport::Server;
use tracing::info;

#[derive(Parser)]
#[command(name = "gtc-gate", about = "Grand Theft Claw gRPC Supervisor Middleware")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:50051")]
    listen: SocketAddr,
    #[arg(long, default_value = "/var/lib/gtc/ledger.db")]
    ledger_db: PathBuf,
    #[arg(long, default_value = "/var/lib/gtc/ocsf-events.jsonl")]
    ocsf_jsonl: PathBuf,
    #[arg(long, default_value = "urn:grand-theft-claw:gate")]
    audience: String,
    #[arg(long, default_value = "")]
    expected_extension_token: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let _ = gtc_ledger::Ledger::open(&cli.ledger_db)?;
    gtc_ledger::ocsf::spawn_ocsf_tailer(cli.ledger_db.clone(), cli.ocsf_jsonl.clone()).await;

    let token_auth_enabled = !cli.expected_extension_token.is_empty();
    let svc = GtcGateService::new(cli.ledger_db, cli.ocsf_jsonl, cli.audience)
        .with_expected_extension_token(cli.expected_extension_token);
    let (mw_server, hooks_server) = svc.into_servers();

    info!(
        addr = %cli.listen,
        extension_token_auth = token_auth_enabled,
        "Starting gtc-gate OpenShell Supervisor Middleware"
    );
    Server::builder()
        .add_service(mw_server)
        .add_service(hooks_server)
        .serve(cli.listen)
        .await?;

    Ok(())
}
