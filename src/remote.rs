use std::{
    collections::VecDeque,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command as Process, Stdio},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
        Arc, Mutex, OnceLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use pgp::types::PublicKeyTrait;
use rand::thread_rng;
use sha1::{Digest, Sha1};

use crate::{
    protocol::{self, Reply, Request, SearchJob, DEFAULT_COUNT, VERSION, WINDOW},
    utils::{format_number, init_logger, init_progress_bar, Args, HashPattern, VanitySecretKey},
};

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const SSH_DIAGNOSTIC_LIMIT: usize = 16 * 1024;
const SSH_DIAGNOSTIC_WAIT: Duration = Duration::from_millis(300);
const SSH_WORKER: &str = "~/.local/bin/opencl_vanity_gpg";
const DEFAULT_SSH: &str = "vanity-gpu";
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[derive(clap::Args, Clone)]
pub struct SshOptions {
    /// SSH user@host or a host alias in the OpenSSH config
    #[arg(long, default_value = DEFAULT_SSH)]
    pub ssh: String,

    /// Override the OpenSSH port
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub ssh_port: Option<u16>,

    /// Local path to the SSH identity file
    #[arg(long)]
    pub ssh_identity: Option<PathBuf>,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            ssh: DEFAULT_SSH.to_owned(),
            ssh_port: None,
            ssh_identity: None,
        }
    }
}

#[derive(clap::Parser)]
#[command(
    bin_name = "opencl_vanity_gpg remote",
    about = "Search on a remote OpenCL worker over SSH"
)]
pub struct Command {
    #[command(flatten)]
    ssh: SshOptions,
    #[command(flatten)]
    search: Args,
    /// Request shutdown of the SSH host after saving all requested keys
    #[arg(long, conflicts_with = "list_device")]
    shutdown_remote: bool,
}

pub struct Session {
    child: Child,
    requests: Option<SyncSender<Request>>,
    replies: Option<Receiver<Result<Reply>>>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    diagnostics: Arc<SshDiagnostics>,
    devices: Vec<String>,
}

#[derive(Default)]
struct SshDiagnostics {
    tail: Mutex<Vec<u8>>,
    interactive: AtomicBool,
}

impl SshDiagnostics {
    fn read(&self, mut stderr: impl Read) {
        let mut chunk = [0; 1024];
        loop {
            let size = match stderr.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let bytes = &chunk[..size];
            {
                let mut tail = self.tail.lock().unwrap();
                let excess = (tail.len() + bytes.len()).saturating_sub(SSH_DIAGNOSTIC_LIMIT);
                tail.drain(..excess);
                tail.extend_from_slice(bytes);
            }
            if self.interactive.load(Ordering::Relaxed) {
                let mut terminal = io::stderr().lock();
                let _ = terminal.write_all(diagnostic_text(bytes).as_bytes());
                let _ = terminal.flush();
            }
        }
    }
}

fn diagnostic_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|ch| matches!(ch, '\n' | '\t') || !ch.is_control())
        .collect()
}

impl Session {
    pub fn connect(options: &SshOptions, interactive: bool) -> Result<Self> {
        ensure!(
            !options.ssh.is_empty()
                && !options.ssh.starts_with('-')
                && !options.ssh.chars().any(char::is_whitespace),
            "Enter an SSH user@host or a host alias"
        );
        ensure!(
            options.ssh_port != Some(0),
            "SSH port must be between 1 and 65535"
        );
        install_interrupt_handler()?;

        let mut command = Process::new(if cfg!(windows) { "ssh.exe" } else { "ssh" });
        command.args([
            "-T",
            "-a",
            "-x",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=10",
        ]);
        command.args([
            "-o",
            if interactive {
                "BatchMode=no"
            } else {
                "BatchMode=yes"
            },
        ]);
        command.args([
            "-o",
            if interactive {
                "StrictHostKeyChecking=ask"
            } else {
                "StrictHostKeyChecking=yes"
            },
        ]);
        if let Some(port) = options.ssh_port {
            command.arg("-p").arg(port.to_string());
        }
        if let Some(ref identity) = options.ssh_identity {
            command.arg("-i").arg(identity);
        }
        let mut child = command
            .args(["--", &options.ssh, SSH_WORKER, "worker", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot start the system OpenSSH client")?;

        let mut input = child.stdin.take().expect("piped SSH stdin");
        let mut output = child.stdout.take().expect("piped SSH stdout");
        let stderr = child.stderr.take().expect("piped SSH stderr");
        let diagnostics = Arc::new(SshDiagnostics::default());
        diagnostics
            .interactive
            .store(interactive, Ordering::Relaxed);
        let stderr_reader = {
            let diagnostics = Arc::clone(&diagnostics);
            thread::spawn(move || diagnostics.read(stderr))
        };
        let (requests, outgoing) = mpsc::sync_channel(WINDOW);
        let (incoming, replies) = mpsc::sync_channel(WINDOW);
        let send_error = incoming.clone();
        let writer = thread::spawn(move || {
            for request in outgoing {
                if let Err(error) = protocol::send(&mut input, &request) {
                    let _ = send_error.send(Err(error.context("SSH write failed")));
                    break;
                }
            }
        });
        let reader = thread::spawn(move || loop {
            match protocol::receive(&mut output) {
                Ok(Some(reply)) => {
                    if incoming.send(Ok(reply)).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = incoming.send(Err(anyhow!("SSH worker disconnected")));
                    break;
                }
                Err(error) => {
                    let _ = incoming.send(Err(error.context("Worker protocol read failed")));
                    break;
                }
            }
        });
        let mut session = Self {
            child,
            requests: Some(requests),
            replies: Some(replies),
            reader: Some(reader),
            writer: Some(writer),
            stderr_reader: Some(stderr_reader),
            diagnostics,
            devices: Vec::new(),
        };
        session
            .send(Request::Hello { version: VERSION })
            .context("SSH worker handshake failed")?;
        // Interactive SSH may be waiting for the user's password or host-key confirmation.
        let timeout = if interactive {
            Duration::from_secs(300)
        } else {
            RESPONSE_TIMEOUT
        };
        match session
            .receive(timeout)
            .context("SSH worker handshake failed")?
        {
            Some(Reply::Hello {
                version: VERSION,
                devices,
            }) => {
                session.devices = devices
                    .into_iter()
                    .map(|device| device.chars().filter(|ch| !ch.is_control()).collect())
                    .collect();
            }
            Some(Reply::Hello { version, .. }) => {
                bail!(
                    "Incompatible Worker protocol: expected version {VERSION}, received {version}"
                )
            }
            Some(_) => bail!("SSH worker handshake failed: expected a Worker hello message"),
            None => {
                return Err(
                    session.diagnose(anyhow!("Timed out waiting for the SSH worker handshake"))
                );
            }
        }
        session
            .diagnostics
            .interactive
            .store(false, Ordering::Relaxed);
        Ok(session)
    }

    pub fn devices(&self) -> &[String] {
        &self.devices
    }

    pub fn was_interrupted() -> bool {
        INTERRUPTED.load(Ordering::Relaxed)
    }

    fn send(&mut self, message: Request) -> Result<()> {
        ensure!(!Self::was_interrupted(), "Remote session interrupted");
        self.requests
            .as_ref()
            .unwrap()
            .try_send(message)
            .map_err(|error| self.diagnose(anyhow!("SSH worker send queue unavailable: {error}")))
    }

    fn receive(&mut self, timeout: Duration) -> Result<Option<Reply>> {
        let start = Instant::now();
        loop {
            ensure!(!Self::was_interrupted(), "Remote session interrupted");
            let wait = timeout.saturating_sub(start.elapsed());
            match self
                .replies
                .as_ref()
                .unwrap()
                .recv_timeout(wait.min(Duration::from_millis(100)))
            {
                Ok(reply) => return reply.map(Some).map_err(|error| self.diagnose(error)),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(self.diagnose(anyhow!("SSH worker disconnected")));
                }
                Err(RecvTimeoutError::Timeout) if start.elapsed() >= timeout => return Ok(None),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    fn diagnose(&mut self, error: anyhow::Error) -> anyhow::Error {
        // Stdout may close before OpenSSH flushes stderr or reports its exit status.
        let start = Instant::now();
        let mut status = self.child.try_wait().ok().flatten();
        while start.elapsed() < SSH_DIAGNOSTIC_WAIT
            && (status.is_none() || !self.stderr_reader.as_ref().unwrap().is_finished())
        {
            thread::sleep(Duration::from_millis(5));
            if status.is_none() {
                status = self.child.try_wait().ok().flatten();
            }
        }

        let mut message = format!("{error:#}");
        if let Some(status) = status {
            message.push_str(&format!("\nOpenSSH exit status: {status}"));
            match status.code() {
                Some(127) => message.push_str(&format!(
                    "\nRemote Worker command not found: {SSH_WORKER} worker --stdio"
                )),
                Some(126) => message.push_str(&format!(
                    "\nRemote Worker command could not be executed: {SSH_WORKER} worker --stdio"
                )),
                _ => {}
            }
        }
        let stderr = diagnostic_text(&self.diagnostics.tail.lock().unwrap());
        if !stderr.trim().is_empty() {
            message.push_str("\nSSH stderr:\n");
            message.push_str(stderr.trim_end());
        }
        anyhow!(message)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.diagnostics.interactive.store(false, Ordering::Relaxed);
        self.requests.take();
        self.replies.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(stderr_reader) = self.stderr_reader.take() {
            // A ProxyCommand may still have inherited stderr after OpenSSH exits.
            if stderr_reader.is_finished() {
                let _ = stderr_reader.join();
            }
        }
    }
}

fn install_interrupt_handler() -> Result<()> {
    static HANDLER: OnceLock<Result<(), ctrlc::Error>> = OnceLock::new();
    HANDLER
        .get_or_init(|| ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed)))
        .as_ref()
        .map_err(|error| anyhow!("Cannot handle Ctrl+C: {error}"))?;
    Ok(())
}

pub fn run_command(mut command: Command) -> Result<()> {
    validate_args(&mut command.search, command.shutdown_remote)?;
    let session = Session::connect(&command.ssh, false)?;
    if command.search.list_device {
        for (index, device) in session.devices().iter().enumerate() {
            println!("Device #{index} - {device}");
        }
        return Ok(());
    }
    run_search(command.search, session, command.shutdown_remote)
}

pub fn validate_args(args: &mut Args, shutdown_remote: bool) -> Result<()> {
    ensure!(
        args.filter.is_none(),
        "--filter is only available for local searches"
    );
    args.no_secret_key_logging = true;
    ensure!(
        !shutdown_remote || args.target_hits().is_some(),
        "Remote shutdown requires a result count (--count or --oneshot)"
    );
    if args.list_device {
        return Ok(());
    }
    let pattern = args
        .pattern
        .as_deref()
        .context("Remote searches require --pattern")?;
    ensure!(pattern.is_ascii(), "Remote patterns must use ASCII");
    HashPattern::from_str(pattern)?;
    ensure!(
        args.output
            .as_ref()
            .is_some_and(|path| !path.trim().is_empty()),
        "Remote searches require a local output directory"
    );
    ensure!(
        args.thread != Some(0) && args.iteration > 0,
        "Threads and iterations must be positive"
    );
    if let Some(start) = args.start_timestamp {
        u32::try_from(start).context("Starting timestamp is outside the OpenPGP v4 range")?;
    }
    timeout(args)?;
    Ok(())
}

fn timeout(args: &Args) -> Result<Option<Duration>> {
    args.timeout
        .map(Duration::try_from_secs_f64)
        .transpose()
        .context("Invalid search timeout")
}

pub fn run_search(mut args: Args, mut session: Session, shutdown_remote: bool) -> Result<()> {
    validate_args(&mut args, shutdown_remote)?;
    ensure!(!args.list_device, "Device listing is separate from search");
    ensure!(
        !session.devices().is_empty(),
        "The worker reports no OpenCL devices"
    );
    if let Some(device) = args.device {
        ensure!(
            device < session.devices().len(),
            "Remote device #{device} does not exist"
        );
    }
    let pattern = HashPattern::from_str(args.pattern.as_deref().unwrap())?;
    let base = args
        .start_timestamp
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let base = u32::try_from(base).context("Starting timestamp is outside the OpenPGP v4 range")?;
    let max_offset = args.max_time_range.unwrap_or((DEFAULT_COUNT - 1) as u32);
    let count = protocol::range_len(base, args.future_timestamp, max_offset);
    let timeout = timeout(&args)?;
    let output = Path::new(args.output.as_ref().unwrap());
    let target = args.target_hits();

    session.send(Request::Start {
        device: args.device,
        thread: args.thread,
        iteration: args.iteration,
        future: args.future_timestamp,
        pattern: pattern.pattern.clone(),
        allow_shutdown: shutdown_remote,
    })?;
    let ready = session.receive(RESPONSE_TIMEOUT);
    let ready = if shutdown_remote {
        ready.context("The worker did not accept auto-shutdown. Install the updated Linux worker and check /usr/bin/shutdown")?
    } else {
        ready?
    };
    match ready {
        Some(Reply::Ready) => {}
        Some(_) => bail!("Unexpected worker response to search configuration"),
        None => return Err(session.diagnose(anyhow!("Timed out waiting for the worker to start"))),
    }

    fs::create_dir_all(output).context("Cannot create the local key output directory")?;
    let bars = init_logger();
    let bar = init_progress_bar(&bars, Some(pattern.possibliity), args.no_progress);
    let mut rng = thread_rng();
    let mut pending = VecDeque::with_capacity(WINDOW);
    let mut id = 0_u64;
    let mut hashed = 0_u64;
    let mut saved = 0;
    let started = Instant::now();
    let mut last_hit = started;
    'search: loop {
        let mut ready = None;
        while pending.len() < WINDOW {
            if timeout.is_some_and(|timeout| started.elapsed() >= timeout) {
                break 'search;
            }
            if !pending.is_empty() {
                ready = session.receive(Duration::ZERO)?;
                if ready.is_some() {
                    break;
                }
            }
            let key = VanitySecretKey::new(args.cipher_suite, args.user_id.clone(), &mut rng);
            if timeout.is_some_and(|timeout| started.elapsed() >= timeout) {
                break 'search;
            }
            let mut public_input = key.hashdata();
            protocol::validate_public_input(&public_input)?;
            protocol::set_timestamp(&mut public_input, base);
            session.send(Request::Search(SearchJob {
                id,
                public_input,
                count,
            }))?;
            pending.push_back((id, key));
            id += 1;
        }

        let wait = timeout.map_or(RESPONSE_TIMEOUT, |limit| {
            RESPONSE_TIMEOUT.min(limit.saturating_sub(started.elapsed()))
        });
        let reply = match ready {
            Some(reply) => Some(reply),
            None => session.receive(wait)?,
        };
        let (job_id, timestamp) = match reply {
            Some(Reply::Result { id, timestamp }) => (id, timestamp),
            Some(_) => bail!("Unexpected worker response during search"),
            None if timeout.is_some_and(|timeout| started.elapsed() >= timeout) => break,
            None => return Err(session.diagnose(anyhow!("Timed out waiting for the SSH worker"))),
        };
        let (expected_id, mut key) = pending.pop_front().unwrap();
        ensure!(
            job_id == expected_id,
            "Worker result has an unexpected job ID"
        );
        hashed = hashed.saturating_add(count);
        bar.inc(count);

        if let Some(timestamp) = timestamp {
            let digest = verify_hit(
                &key,
                &pattern,
                base,
                args.future_timestamp,
                count,
                timestamp,
            )?;
            key.edit_timestamp(timestamp, &mut rng);
            ensure!(
                key.target_fingerprint().as_bytes() == digest,
                "Local key fingerprint differs after signing"
            );
            let primary = hex::encode_upper(key.secret_key.fingerprint().as_bytes());
            let path = output.join(format!("{primary}-sec.asc"));
            let mut file = tempfile::NamedTempFile::new_in(output)?;
            file.write_all(key.to_armored_string()?.as_bytes())?;
            if shutdown_remote {
                file.as_file().sync_all()?;
            }
            file.persist_noclobber(&path)
                .with_context(|| format!("Cannot save {}", path.display()))?;
            saved += 1;

            key.log_state(true);
            let elapsed = last_hit.elapsed().as_secs_f64();
            log::info!(
                "Searched: {} Time: {:.2}s Speed: {} candidates/s",
                format_number(hashed as f64),
                elapsed,
                format_number(hashed as f64 / elapsed)
            );
            log::info!("Saved {}", path.display());
            if let Some(target) = target {
                log::info!("Saved {saved}/{target} requested keys");
                if saved >= target {
                    bar.finish_and_clear();
                    if shutdown_remote {
                        session.shutdown_instance().context(
                            "Keys saved locally; remote shutdown could not be confirmed",
                        )?;
                    }
                    return Ok(());
                }
            }
            hashed = 0;
            bar.reset();
            last_hit = Instant::now();
        }
    }
    log::info!("Timeout!");
    bar.finish_and_clear();
    Ok(())
}

impl Session {
    fn shutdown_instance(&mut self) -> Result<()> {
        self.send(Request::Shutdown)?;
        let start = Instant::now();
        loop {
            match self.receive(RESPONSE_TIMEOUT.saturating_sub(start.elapsed()))? {
                Some(Reply::ShutdownAccepted) => {
                    log::info!("The remote shutdown command returned successfully");
                    return Ok(());
                }
                Some(Reply::Result { .. }) if start.elapsed() < RESPONSE_TIMEOUT => {}
                Some(_) => bail!("Unexpected worker response to shutdown"),
                None => bail!("Timed out waiting for shutdown acknowledgement"),
            }
        }
    }
}

fn verify_hit(
    key: &VanitySecretKey,
    pattern: &HashPattern,
    base: u32,
    future: bool,
    count: u64,
    timestamp: u32,
) -> Result<[u8; 20]> {
    let offset = if future {
        timestamp.checked_sub(base)
    } else {
        base.checked_sub(timestamp)
    };
    ensure!(
        offset.is_some_and(|offset| u64::from(offset) < count),
        "Worker returned an out-of-range timestamp"
    );
    let mut input = key.hashdata();
    protocol::set_timestamp(&mut input, timestamp);
    let digest: [u8; 20] = Sha1::digest(input).into();
    ensure!(
        pattern.is_match(&digest),
        "Worker returned a timestamp that does not match the pattern"
    );
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::CipherSuite;

    #[test]
    fn verifies_the_exact_target_and_rejects_forged_or_out_of_range_hits() {
        let mut rng = thread_rng();
        for suite in [CipherSuite::Ed25519, CipherSuite::Cv25519] {
            let mut key = VanitySecretKey::new(suite, "local-only@example.com".into(), &mut rng);
            let base = 1_700_000_000;
            key.edit_timestamp(base, &mut rng);
            let fingerprint = hex::encode_upper(key.target_fingerprint().as_bytes());
            let exact = HashPattern::from_str(&fingerprint).unwrap();
            assert!(verify_hit(&key, &exact, base, false, 1, base).is_ok());
            assert!(verify_hit(&key, &exact, base, false, 1, base - 1).is_err());
            assert!(verify_hit(&key, &exact, base, false, 2, base - 1).is_err());

            let mut input = key.hashdata();
            protocol::set_timestamp(&mut input, base);
            let mut wire = Vec::new();
            protocol::send(
                &mut wire,
                &Request::Search(SearchJob {
                    id: 1,
                    public_input: input,
                    count: 1,
                }),
            )
            .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&wire[4..]).unwrap();
            let object = json.as_object().unwrap();
            assert_eq!(object.len(), 4);
            assert!(object.contains_key("public_input"));
            assert!(!wire
                .windows(b"local-only".len())
                .any(|bytes| bytes == b"local-only"));
        }
    }
}
