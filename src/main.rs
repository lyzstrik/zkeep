use clap::CommandFactory;
use clap_complete::env::CompleteEnv;

fn main() {
    CompleteEnv::with_factory(zkeep::cli::Cli::command).complete();

    if let Err(err) = zkeep::cli::run_from_env() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
