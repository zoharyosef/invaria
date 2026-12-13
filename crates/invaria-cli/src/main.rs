use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use invaria_cli::cli::{Cli, Commands};
use invaria_cli::commands::schema::run_schema;
use invaria_cli::error::{EXIT_PASS, InvariaError, exit_code_from_anyhow};

fn init_tracing(verbose: bool) {
    let default_level = if verbose { "debug" } else { "warn" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let verbose = matches!(&cli.command, Commands::Verify(args) if args.verbose);
    init_tracing(verbose);

    match cli.command {
        Commands::Verify(_) => Err(InvariaError::Unimplemented("verify").into()),
        Commands::Init(_) => Err(InvariaError::Unimplemented("init").into()),
        Commands::Schema(args) => Ok(run_schema(&args.out)?),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::from(EXIT_PASS),
        Err(err) => {
            eprintln!("error: {err:#}");
            exit_code_from_anyhow(&err)
        }
    }
}
