use std::process::ExitCode;

use envault::{cli, files};

fn main() -> ExitCode {
    let result = files::harden_process().and_then(cli::run);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("envault: {}", error.message);
            ExitCode::from(error.code)
        }
    }
}
