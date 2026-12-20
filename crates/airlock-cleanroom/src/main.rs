use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "airlock-cleanroom", about = "Deterministic Clean-Room PR Scanner")]
struct Cli {
    #[arg(long)]
    repo: PathBuf,
    #[arg(long, default_value = "main")]
    base: String,
    #[arg(long, default_value = "HEAD")]
    head: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let report = airlock_cleanroom::scan_git_diff(&cli.repo, &cli.base, &cli.head)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.passed {
        std::process::exit(1);
    }
    Ok(())
}
