mod signals;
mod child;
mod network;
mod hardening;
mod cgroup;
mod linux;
mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::parse_args(std::env::args_os().skip(1)) {
        Ok(None) => { println!("{}", cli::USAGE); ExitCode::SUCCESS }
        Ok(Some(_)) => {
            eprintln!("wisp: runtime assembly is not implemented in this initial scaffold");
            ExitCode::from(125)
        }
        Err(error) => {
            eprintln!("wisp: {error}\n\n{}", cli::USAGE);
            ExitCode::from(2)
        }
    }
}
