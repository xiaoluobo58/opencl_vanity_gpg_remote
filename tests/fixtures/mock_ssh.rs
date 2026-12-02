use std::{
    env,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    thread,
};

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let identity = env::var_os("VANITY_TEST_IDENTITY").unwrap();
    assert!(args
        .windows(2)
        .any(|pair| pair[0] == "-i" && pair[1] == identity));
    assert!(args
        .windows(2)
        .any(|pair| pair[0] == "-p" && pair[1] == "12345"));
    assert!(args.iter().any(|arg| arg == "test@example.invalid"));
    let command = args.last().unwrap().to_str().unwrap();
    assert!(command.starts_with("sh -c '"));
    assert!(command.contains("$HOME/opencl_vanity_gpg_worker"));
    assert!(command.contains("$HOME/.local/bin/opencl_vanity_gpg"));
    assert!(command.contains(r#"exec "$worker" worker --stdio"#));

    if let Ok(status) = env::var("VANITY_TEST_SSH_EXIT") {
        if let Ok(diagnostics) = env::var("VANITY_TEST_SSH_STDERR") {
            let mut stderr = io::stderr().lock();
            stderr.write_all(diagnostics.as_bytes())?;
            stderr.flush()?;
        }
        std::process::exit(status.parse().unwrap());
    }

    let mut socket = TcpStream::connect(env::var("VANITY_TEST_WORKER").unwrap())?;
    let mut outgoing = socket.try_clone()?;
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut outgoing);
        let _ = outgoing.shutdown(Shutdown::Write);
    });
    let mut frame = [0; 4096];
    let mut stdout = io::stdout().lock();
    loop {
        let n = socket.read(&mut frame)?;
        if n == 0 {
            return Ok(());
        }
        stdout.write_all(&frame[..n])?;
        stdout.flush()?;
    }
}
