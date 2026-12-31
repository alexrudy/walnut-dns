//! `walnut`: one command for the walnut-dns tools.
//!
//! - `walnut query`: look up a name through the configured nameservers
//! - `walnut zone`: load, show and notify the zones in a walnut database
//!
//! The DNS server is a separate binary, `walnut-server`.
#![cfg(feature = "cli")]

use std::process::ExitCode;

use tracing_subscriber::EnvFilter;

mod query;
mod zone;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .compact()
        .with_ansi(use_colour())
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = clap::Command::new("walnut")
        .about("Tools for walnut-dns")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(query::command())
        .subcommand(zone::command())
        .get_matches();

    let result = match args.subcommand() {
        Some(("query", matches)) => query::run(matches),
        Some(("zone", matches)) => zone::run(matches),
        _ => unreachable!("a subcommand is required"),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// Colour the log only for a person at a terminal: not in a file or a pipe, and not when
/// `NO_COLOR` asks for none (<https://no-color.org>).
fn use_colour() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}
