#[cfg(feature = "opencl")]
mod gpu;
#[cfg(all(feature = "controller", feature = "opencl"))]
mod local;
mod protocol;
#[cfg(feature = "controller")]
mod remote;
#[cfg(feature = "controller")]
mod tui;
mod utils;
#[cfg(all(windows, feature = "controller"))]
mod windows_ssh;
#[cfg(feature = "opencl")]
mod worker;

#[cfg(not(any(feature = "controller", feature = "opencl")))]
compile_error!("Enable the controller or opencl feature.");

fn main() -> anyhow::Result<()> {
    #[cfg(all(windows, feature = "controller"))]
    if let Some(event) = std::env::var_os(windows_ssh::ASKPASS_EVENT) {
        return windows_ssh::askpass(event);
    }
    let mut arguments = std::env::args_os();
    let executable = arguments.next().unwrap_or_default();
    match arguments
        .next()
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
    {
        #[cfg(feature = "controller")]
        Some("tui") => {
            use clap::Parser;
            TuiCommand::parse_from(std::iter::once(executable).chain(arguments));
            tui::run()
        }
        #[cfg(feature = "controller")]
        Some("remote") => {
            use clap::Parser;
            let command = remote::Command::parse_from(std::iter::once(executable).chain(arguments));
            remote::run_command(command)
        }
        #[cfg(feature = "opencl")]
        Some("worker") => {
            use clap::Parser;
            let command = worker::Command::parse_from(std::iter::once(executable).chain(arguments));
            worker::run(command)
        }
        _ => {
            #[cfg(feature = "controller")]
            {
                use clap::Parser;
                run_local(utils::Args::parse())
            }
            #[cfg(not(feature = "controller"))]
            anyhow::bail!("This build supports the worker subcommand. Try worker --help.");
        }
    }
}

#[cfg(feature = "controller")]
#[derive(clap::Parser)]
#[command(
    bin_name = "opencl_vanity_gpg tui",
    about = "Interactive local or remote search"
)]
struct TuiCommand {}

#[cfg(feature = "controller")]
fn run_local(args: utils::Args) -> anyhow::Result<()> {
    #[cfg(feature = "opencl")]
    return local::run(args);
    #[cfg(not(feature = "opencl"))]
    {
        let _ = args;
        anyhow::bail!("This build supports remote search. Local search requires OpenCL.");
    }
}
