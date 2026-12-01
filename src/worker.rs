use std::{
    io,
    process::{Command as Process, Stdio},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
        Arc,
    },
    thread,
};

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;

use crate::{
    gpu::{select_device, GpuSearch},
    protocol::{self, Reply, Request, VERSION, WINDOW},
    utils::{DeviceList, HashPattern},
};

const SHUTDOWN_COMMAND: &str = "/usr/bin/shutdown";

#[derive(Parser)]
#[command(
    bin_name = "opencl_vanity_gpg worker",
    about = "Run an OpenCL search worker"
)]
pub struct Command {
    /// Read and write protocol messages on standard input and output
    #[arg(long, required = true)]
    stdio: bool,
}

pub fn run(_: Command) -> Result<()> {
    let (sender, requests) = mpsc::sync_channel(WINDOW);
    let disconnected = Arc::new(AtomicBool::new(false));
    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let reader_cancelled = Arc::clone(&disconnected);
    let reader_shutdown = Arc::clone(&shutdown_requested);
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            match protocol::receive(&mut input) {
                Ok(Some(request)) => {
                    if matches!(request, Request::Shutdown) {
                        reader_shutdown.store(true, Ordering::Relaxed);
                    }
                    if sender.try_send(Ok(request)).is_err() {
                        reader_cancelled.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(None) => {
                    reader_cancelled.store(true, Ordering::Relaxed);
                    break;
                }
                Err(error) => {
                    reader_cancelled.store(true, Ordering::Relaxed);
                    let _ = sender.try_send(Err(error));
                    break;
                }
            }
        }
    });
    let mut output = io::stdout().lock();
    match serve(requests, &mut output, &disconnected, &shutdown_requested) {
        Err(error)
            if error.chain().any(|cause| {
                cause.downcast_ref::<io::Error>().is_some_and(|io| {
                    io.kind() == io::ErrorKind::BrokenPipe
                        || (cfg!(windows) && matches!(io.raw_os_error(), Some(109 | 232 | 233)))
                })
            }) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn serve(
    requests: Receiver<Result<Request>>,
    output: &mut impl io::Write,
    disconnected: &AtomicBool,
    shutdown_requested: &AtomicBool,
) -> Result<()> {
    match requests.recv().ok().transpose()? {
        Some(Request::Hello { version: VERSION }) => {}
        _ => bail!("Incompatible protocol handshake"),
    }

    let devices = DeviceList::new()?;
    protocol::send(
        output,
        &Reply::Hello {
            version: VERSION,
            devices: devices.iter().map(|device| format!("{device:?}")).collect(),
        },
    )?;
    let Some(request) = requests.recv().ok().transpose()? else {
        return Ok(());
    };
    let Request::Start {
        device,
        thread,
        iteration,
        future,
        pattern,
        allow_shutdown,
    } = request
    else {
        bail!("Expected search settings");
    };
    if allow_shutdown {
        ensure!(
            cfg!(target_os = "linux"),
            "Automatic shutdown requires a Linux worker"
        );
        let command = std::fs::File::open(SHUTDOWN_COMMAND)
            .and_then(|command| command.metadata())
            .with_context(|| format!("Cannot access {SHUTDOWN_COMMAND}"))?;
        ensure!(
            command.is_file(),
            "{SHUTDOWN_COMMAND} is not a command file"
        );
    }
    ensure!(
        pattern.len() <= 40 && pattern.is_ascii(),
        "Invalid remote pattern"
    );
    let pattern = HashPattern::from_str(&pattern)?;
    let mut search = GpuSearch::new(
        select_device(&devices, device)?,
        thread,
        iteration,
        pattern.filter,
        future,
    )?;
    protocol::send(output, &Reply::Ready)?;

    while let Some(request) = requests.recv().ok().transpose()? {
        let job = match request {
            Request::Search(job) => job,
            Request::Shutdown => {
                ensure!(
                    allow_shutdown,
                    "This search did not enable automatic shutdown"
                );
                let status = Process::new(SHUTDOWN_COMMAND)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .status()
                    .with_context(|| format!("Could not start {SHUTDOWN_COMMAND}"))?;
                ensure!(status.success(), "{SHUTDOWN_COMMAND} failed: {status}");
                protocol::send(output, &Reply::ShutdownAccepted)?;
                break;
            }
            _ => bail!("Expected a search job or shutdown request"),
        };
        if shutdown_requested.load(Ordering::Relaxed) {
            continue;
        }
        job.validate(future)
            .context("Worker rejected the search job")?;
        let cancelled =
            || disconnected.load(Ordering::Relaxed) || shutdown_requested.load(Ordering::Relaxed);
        let timestamps = search.run_batch(job.public_inputs, job.count, cancelled)?;
        if shutdown_requested.load(Ordering::Relaxed) {
            continue;
        }
        if disconnected.load(Ordering::Relaxed) {
            break;
        }
        protocol::send(
            output,
            &Reply::Result {
                id: job.id,
                timestamps,
            },
        )?;
    }
    Ok(())
}
