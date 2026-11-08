use std::process::ExitCode;

use clap::Parser as _;
use walnut_api::config::Config;

#[derive(Debug, clap::Parser)]
struct Args {
    #[clap(short, long, value_name = "FILE")]
    config: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    let args = Args::parse();
    let config = Config::from_file(&args.config)?;

    walnut_api::serve(config).await?;

    Ok(())
}
