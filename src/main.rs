use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match nix_migrate::cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nix-migrate: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}
