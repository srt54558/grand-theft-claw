use airlock_gate::AirlockGateService;
use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use tonic::transport::Server;
use tracing::info;

#[derive(Parser)]
#[command(name = "airlock-gate", about = "CleanRoom Airlock gRPC Supervisor Middleware")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:50051")]
    listen: SocketAddr,
    #[arg(long, default_value = "/var/lib/airlock/ledger.db")]
    ledger_db: PathBuf,
    #[arg(long, default_value = "/var/lib/airlock/ocsf-events.jsonl")]
    ocsf_jsonl: PathBuf,
    #[arg(long, default_value = "urn:cleanroom-airlock:gate")]
    audience: String,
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
    let _ = airlock_ledger::Ledger::open(&cli.ledger_db)?;
    airlock_ledger::ocsf::spawn_ocsf_tailer(cli.ledger_db.clone(), cli.ocsf_jsonl.clone()).await;

    let svc = AirlockGateService::new(cli.ledger_db, cli.ocsf_jsonl, cli.audience);
    let (mw_server, hooks_server) = svc.into_servers();

    info!(addr = %cli.listen, "Starting airlock-gate OpenShell Supervisor Middleware");
    Server::builder()
        .add_service(mw_server)
        .add_service(hooks_server)
        .serve(cli.listen)
        .await?;

    Ok(())
}
