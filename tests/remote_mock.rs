#![cfg(feature = "controller")]

use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use pgp::{types::PublicKeyTrait, Deserializable, SignedSecretKey};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tempfile::TempDir;

const USER_ID: &str = "Local Only <never-send@example.invalid>";
const BASE: u32 = 1_640_995_200;
const WAIT: Duration = Duration::from_secs(10);

struct Running(Option<Child>);

impl Running {
    fn output(mut self) -> Output {
        let child = self.0.as_mut().unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < WAIT, "controller did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_message(socket: &mut TcpStream) -> Value {
    let mut length = [0; 4];
    socket
        .read_exact(&mut length)
        .expect("read controller message size");
    let length = u32::from_be_bytes(length) as usize;
    assert!(
        (1..=140_000).contains(&length),
        "invalid message size {length}"
    );
    let mut payload = vec![0; length];
    socket
        .read_exact(&mut payload)
        .expect("read controller message");
    let text = std::str::from_utf8(&payload).unwrap();
    assert!(!text.contains("never-send@example.invalid"));
    assert!(!text.contains("PRIVATE KEY"));
    serde_json::from_str(text).unwrap()
}

fn send_message(socket: &mut TcpStream, value: Value) {
    let payload = serde_json::to_vec(&value).unwrap();
    socket
        .write_all(&(payload.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(&payload).unwrap();
}

fn exact_fields(message: &Value, expected: &[&str]) {
    let actual: BTreeSet<_> = message
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        actual,
        expected.iter().copied().collect(),
        "unexpected wire fields"
    );
}

struct Harness {
    directory: TempDir,
    controller: PathBuf,
    ssh_identity: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let directory = TempDir::new().unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mock_ssh.rs");
        let suffix = env::consts::EXE_SUFFIX;
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let result = Command::new(rustc)
            .args(["--crate-name", "vanity_test_ssh", "--edition", "2021"])
            .arg(fixture)
            .arg("-o")
            .arg(directory.path().join(format!("ssh{suffix}")))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let controller = directory.path().join(format!("opencl_vanity_gpg{suffix}"));
        fs::copy(env!("CARGO_BIN_EXE_opencl_vanity_gpg"), &controller).unwrap();
        let ssh_identity = directory.path().join("SSH identity with spaces");
        fs::write(&ssh_identity, b"test fixture").unwrap();
        Self {
            directory,
            controller,
            ssh_identity,
        }
    }

    fn command(&self) -> Command {
        let path = env::join_paths(
            std::iter::once(self.directory.path().to_path_buf())
                .chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
        )
        .unwrap();
        let mut command = Command::new(&self.controller);
        command
            .current_dir(self.directory.path())
            .env("PATH", path)
            .env("RUST_LOG", "info")
            .env("VANITY_TEST_IDENTITY", &self.ssh_identity)
            .args([
                "remote",
                "--ssh",
                "test@example.invalid",
                "--ssh-port",
                "12345",
                "--ssh-identity",
            ])
            .arg(&self.ssh_identity)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn start(
        &self,
        label: &str,
        cipher: &str,
        pattern: &str,
        timeout: &str,
    ) -> (Running, TcpStream, PathBuf) {
        self.start_with_options(label, cipher, pattern, timeout, &["--oneshot"])
    }

    fn start_with_options(
        &self,
        label: &str,
        cipher: &str,
        pattern: &str,
        timeout: &str,
        options: &[&str],
    ) -> (Running, TcpStream, PathBuf) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let output_dir = self.directory.path().join(label);
        let child = self
            .command()
            .env(
                "VANITY_TEST_WORKER",
                listener.local_addr().unwrap().to_string(),
            )
            .args(["-c", cipher, "-p", pattern, "-u", USER_ID, "-o"])
            .arg(&output_dir)
            .args(options)
            .args([
                "--start-timestamp",
                &BASE.to_string(),
                "--max-time-range",
                "0",
                "--timeout",
                timeout,
                "--no-progress",
            ])
            .spawn()
            .unwrap();
        let mut running = Running(Some(child));
        let start = Instant::now();
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if running.0.as_mut().unwrap().try_wait().unwrap().is_some() {
                        let output = running.output();
                        panic!(
                            "controller quit before connecting:\n{}",
                            String::from_utf8_lossy(&output.stderr)
                        );
                    }
                    assert!(start.elapsed() < WAIT, "mock SSH process did not connect");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept mock connection: {e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(
            read_message(&mut socket),
            json!({"type":"hello", "version":3})
        );
        send_message(
            &mut socket,
            json!({"type":"hello", "version":3, "devices":["Mock GPU"]}),
        );
        let settings = read_message(&mut socket);
        let mut fields = vec!["type", "device", "thread", "iteration", "future", "pattern"];
        if options.contains(&"--shutdown-remote") {
            fields.push("allow_shutdown");
            assert_eq!(settings["allow_shutdown"], true);
        }
        exact_fields(&settings, &fields);
        assert_eq!(settings["type"], "start");
        assert_eq!(settings["future"], false);
        assert_eq!(settings["iteration"], 512);
        send_message(&mut socket, json!({"type":"ready"}));
        (running, socket, output_dir)
    }
}

#[test]
fn fills_the_remote_window_and_refills_it_after_a_reply() {
    let mock = Harness::new();
    let (running, mut socket, output_dir) = mock.start("full-window", "ed25519", "*", "25");
    let mut pending = Vec::new();
    for id in 0..64 {
        let (job, _) = read_job(&mut socket);
        assert_eq!(job["id"], id);
        pending.push(job);
    }

    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let error = socket.read(&mut [0]).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    socket.set_read_timeout(Some(WAIT)).unwrap();

    reply_with_hits(&mut socket, &pending[0], &[]);
    let (next, _) = read_job(&mut socket);
    assert_eq!(next["id"], 64);
    reply_with_hits(&mut socket, &pending[1], &[(127, BASE)]);
    let output = running.output();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_dir(output_dir).unwrap().count(), 1);
}

#[test]
fn remote_shutdown_is_requested_only_after_the_target_count_is_saved() {
    let mock = Harness::new();
    for shutdown in [false, true] {
        let mut options = vec!["--count", "2"];
        if shutdown {
            options.push("--shutdown-remote");
        }
        let label = if shutdown { "shutdown" } else { "keep-running" };
        let (running, mut socket, output_dir) =
            mock.start_with_options(label, "ed25519", "*", "20", &options);
        let (job, _) = read_job(&mut socket);
        reply_with_hits(&mut socket, &job, &[(0, BASE), (1, BASE), (2, BASE)]);

        if shutdown {
            loop {
                let request = read_message(&mut socket);
                if request == json!({"type":"shutdown"}) {
                    assert_eq!(fs::read_dir(&output_dir).unwrap().count(), 2);
                    send_message(&mut socket, json!({"type":"shutdown_accepted"}));
                    break;
                }
                assert_eq!(request["type"], "search");
            }
        }
        let output = running.output();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(fs::read_dir(&output_dir).unwrap().count(), 2);
        assert_eq!(
            stderr.contains("shutdown command returned successfully"),
            shutdown
        );
        no_secret_output(&output);
    }

    let (running, mut socket, output_dir) = mock.start_with_options(
        "unverified-second-key",
        "ed25519",
        "*",
        "20",
        &["--count", "2", "--shutdown-remote"],
    );
    let (first, _) = read_job(&mut socket);
    let (second, _) = read_job(&mut socket);
    reply_with_hits(&mut socket, &first, &[(0, BASE)]);
    reply_with_hits(&mut socket, &second, &[(1, BASE - 1)]);
    let output = running.output();
    assert!(!output.status.success());
    assert_eq!(fs::read_dir(&output_dir).unwrap().count(), 1);
    assert!(String::from_utf8_lossy(&output.stderr).contains("out-of-range timestamp"));
}

#[test]
fn reports_ssh_exit_and_stderr_before_the_worker_handshake() {
    let mock = Harness::new();
    let first = "ssh: authenticated to the remote host";
    let second = "worker could not start";
    let last = "Linux Worker not found. Upload opencl_vanity_gpg_worker to /home/test.";
    let diagnostics = format!("{first}\n{second}\n{last}");
    for _ in 0..4 {
        let child = mock
            .command()
            .arg("--list-device")
            .env("VANITY_TEST_SSH_EXIT", "127")
            .env("VANITY_TEST_SSH_STDERR", &diagnostics)
            .spawn()
            .unwrap();
        let output = Running(Some(child)).output();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_ssh_exit_code(&stderr, "127");
        assert!(stderr.contains("请将 opencl_vanity_gpg_worker 上传到 SSH 登录用户的主目录"));
        let reported_lines: Vec<_> = stderr.lines().map(str::trim).collect();
        assert!(
            reported_lines
                .windows(3)
                .any(|lines| lines == [first, second, last]),
            "incomplete SSH stderr:\n{stderr}"
        );
    }

    let child = mock
        .command()
        .arg("--list-device")
        .env("VANITY_TEST_SSH_EXIT", "255")
        .env_remove("VANITY_TEST_SSH_STDERR")
        .spawn()
        .unwrap();
    let output = Running(Some(child)).output();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ssh_exit_code(&stderr, "255");
}

fn assert_ssh_exit_code(stderr: &str, code: &str) {
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("OpenSSH exit status:") && line.ends_with(code)),
        "missing OpenSSH exit status {code}:\n{stderr}"
    );
}

fn read_job(socket: &mut TcpStream) -> (Value, Vec<Vec<u8>>) {
    let job = read_message(socket);
    exact_fields(&job, &["type", "id", "public_inputs", "count"]);
    assert_eq!(job["type"], "search");
    assert_eq!(
        job["count"], 1,
        "explicit zero range should only search the base"
    );
    let encoded = job["public_inputs"].as_array().unwrap();
    assert_eq!(encoded.len(), 128);
    let inputs = encoded
        .iter()
        .map(|input| {
            let input = STANDARD.decode(input.as_str().unwrap()).unwrap();
            assert_eq!(input[0], 0x99);
            assert_eq!(
                usize::from(u16::from_be_bytes([input[1], input[2]])),
                input.len() - 3
            );
            assert_eq!(input[3], 4);
            assert_eq!(u32::from_be_bytes(input[4..8].try_into().unwrap()), BASE);
            input
        })
        .collect();
    (job, inputs)
}

fn reply_with_hits(socket: &mut TcpStream, job: &Value, hits: &[(usize, u32)]) {
    let mut timestamps = vec![None; job["public_inputs"].as_array().unwrap().len()];
    for &(index, timestamp) in hits {
        timestamps[index] = Some(timestamp);
    }
    send_message(
        socket,
        json!({"type":"result", "id":job["id"], "timestamps":timestamps}),
    );
}

fn no_secret_output(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("BEGIN PGP PRIVATE KEY"));
    }
}

fn no_key_file(directory: &Path) {
    if directory.is_dir() {
        assert_eq!(fs::read_dir(directory).unwrap().count(), 0);
    }
}

#[test]
fn remote_search_uses_public_packets_and_validates_worker_results() {
    let mock = Harness::new();
    for cipher in ["ed25519", "cv25519"] {
        let (running, mut socket, output_dir) = mock.start(cipher, cipher, "*", "20");
        let (job, inputs) = read_job(&mut socket);
        let hit = inputs.len() - 1;
        reply_with_hits(&mut socket, &job, &[(hit, BASE)]);
        let output = running.output();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        no_secret_output(&output);
        let keys: Vec<_> = fs::read_dir(output_dir)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(keys.len(), 1);
        let input_file = File::open(keys[0].path()).unwrap();
        let (key, _) = SignedSecretKey::from_armor_single(input_file).unwrap();
        let fingerprint = if cipher == "cv25519" {
            key.secret_subkeys[0].fingerprint()
        } else {
            key.fingerprint()
        };
        assert_eq!(fingerprint.as_bytes(), &Sha1::digest(&inputs[hit])[..]);
    }

    let (running, mut socket, output_dir) = mock.start("out-of-range", "ed25519", "*", "20");
    let (job, _) = read_job(&mut socket);
    reply_with_hits(&mut socket, &job, &[(43, BASE - 1)]);
    let output = running.output();
    assert!(!output.status.success(), "out-of-range timestamp accepted");
    no_key_file(&output_dir);
    no_secret_output(&output);

    let (running, mut socket, output_dir) = mock.start("wrong-job", "ed25519", "*", "20");
    let (mut job, _) = read_job(&mut socket);
    job["id"] = json!(job["id"].as_u64().unwrap() + 1);
    reply_with_hits(&mut socket, &job, &[(0, BASE)]);
    let output = running.output();
    assert!(!output.status.success(), "worker replied to the wrong job");
    no_key_file(&output_dir);
    no_secret_output(&output);

    let (running, mut socket, output_dir) = mock.start("disconnect", "ed25519", "*", "20");
    read_job(&mut socket);
    drop(socket);
    let output = running.output();
    assert!(!output.status.success(), "disconnection reported success");
    no_key_file(&output_dir);
    no_secret_output(&output);

    let (running, mut socket, output_dir) = mock.start("timeout", "ed25519", "*", "3");
    read_job(&mut socket);
    let output = running.output();
    assert!(output.status.success(), "overall timeout reported failure");
    assert!(String::from_utf8_lossy(&output.stderr).contains("Timeout!"));
    no_key_file(&output_dir);
    no_secret_output(&output);
}
