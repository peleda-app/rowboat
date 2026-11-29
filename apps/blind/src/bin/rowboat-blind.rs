//! `rowboat-blind`: the blind sync server.
//!
//! `rowboat-blind serve --config FILE` runs it until SIGINT or SIGTERM;
//! `rowboat-blind identity --config FILE` prints the instance's node key (creating it on first
//! use), which a group certifies as a blind node.

use std::path::PathBuf;
use std::process::ExitCode;

use rowboat_blind_server::{Config, instance_key, start};
use tracing::{error, info};

const USAGE: &str =
    "usage: rowboat-blind serve --config FILE | rowboat-blind identity --config FILE";

async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse(args: &[String]) -> Option<(&str, PathBuf)> {
    match args {
        [cmd, flag, path] if flag == "--config" => Some((cmd.as_str(), PathBuf::from(path))),
        _ => None,
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .with_ansi(false)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some((cmd, path)) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let config = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match cmd {
        "identity" => match instance_key(&config.data_dir) {
            Ok(k) => {
                println!("{}", k.node_id());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        "serve" => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async {
                let running = match start(&config, baton_drop::system_clock()).await {
                    Ok(r) => r,
                    Err(e) => {
                        error!(error = %e, "cannot start");
                        return ExitCode::FAILURE;
                    }
                };
                info!(listen = %running.addr, tls = config.tls.is_some(), tickets = config.tickets.is_some(), "blind sync server running");
                signal().await;
                info!("shutting down");
                running.stop().await;
                ExitCode::SUCCESS
            })
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
