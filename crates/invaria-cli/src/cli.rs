use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Top-level CLI definition for the `invaria` binary.
#[derive(Debug, Parser)]
#[command(
    name = "invaria",
    version,
    about = "Deterministic CI gate for API authorization (BOLA/IDOR), workflow step-skipping, and HTTP/2 concurrency verification",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported `invaria` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Execute invariant rules from a config against a target environment.
    Verify(VerifyArgs),
    /// Generate a starter invariants.yaml from a recorded HAR or Playwright trace.
    Init(InitArgs),
    /// Export the JSON Schema for invariants.yaml to a file.
    Schema(SchemaArgs),
}

/// Arguments for `invaria verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Path to invariants.yaml configuration file.
    #[arg(long, value_name = "PATH")]
    pub config: PathBuf,

    /// Write SARIF 2.1.0 report to the given path.
    #[arg(long, value_name = "PATH")]
    pub sarif: Option<PathBuf>,

    /// Write machine-readable JSON report to the given path.
    #[arg(long, value_name = "PATH")]
    pub json: Option<PathBuf>,

    /// Plan requests and validate config without sending network traffic.
    #[arg(long)]
    pub dry_run: bool,

    /// Allow mutating HTTP methods (PUT, PATCH, DELETE) during replay.
    #[arg(long)]
    pub allow_mutations: bool,

    /// Enable verbose diagnostic logging.
    #[arg(short, long)]
    pub verbose: bool,
}

/// Arguments for `invaria init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Path to recorded HAR (.har) or Playwright trace (.zip) file.
    #[arg(long, value_name = "PATH")]
    pub trace: PathBuf,

    /// Output path for the generated invariants.yaml file.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
}

/// Arguments for `invaria schema`.
#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Output path for the generated JSON Schema file.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn verify_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_verify_minimal_and_full_flags() {
        let minimal = Cli::try_parse_from(["invaria", "verify", "--config", "invariants.yaml"])
            .expect("minimal verify flags should parse");
        match minimal.command {
            Commands::Verify(args) => {
                assert_eq!(args.config, PathBuf::from("invariants.yaml"));
                assert!(args.sarif.is_none());
                assert!(args.json.is_none());
                assert!(!args.dry_run);
                assert!(!args.allow_mutations);
                assert!(!args.verbose);
            }
            _ => panic!("expected Verify command"),
        }

        let full = Cli::try_parse_from([
            "invaria",
            "verify",
            "--config",
            "invariants.yaml",
            "--sarif",
            "out.sarif",
            "--json",
            "out.json",
            "--dry-run",
            "--allow-mutations",
            "--verbose",
        ])
        .expect("full verify flags should parse");
        match full.command {
            Commands::Verify(args) => {
                assert_eq!(args.config, PathBuf::from("invariants.yaml"));
                assert_eq!(args.sarif, Some(PathBuf::from("out.sarif")));
                assert_eq!(args.json, Some(PathBuf::from("out.json")));
                assert!(args.dry_run);
                assert!(args.allow_mutations);
                assert!(args.verbose);
            }
            _ => panic!("expected Verify command"),
        }
    }

    #[test]
    fn parses_init_and_schema_commands() {
        let init = Cli::try_parse_from([
            "invaria",
            "init",
            "--trace",
            "trace.har",
            "--out",
            "invariants.yaml",
        ])
        .expect("init flags should parse");
        match init.command {
            Commands::Init(args) => {
                assert_eq!(args.trace, PathBuf::from("trace.har"));
                assert_eq!(args.out, PathBuf::from("invariants.yaml"));
            }
            _ => panic!("expected Init command"),
        }

        let schema = Cli::try_parse_from([
            "invaria",
            "schema",
            "--out",
            "schemas/invariants.schema.json",
        ])
        .expect("schema flags should parse");
        match schema.command {
            Commands::Schema(args) => {
                assert_eq!(args.out, PathBuf::from("schemas/invariants.schema.json"));
            }
            _ => panic!("expected Schema command"),
        }
    }
}
