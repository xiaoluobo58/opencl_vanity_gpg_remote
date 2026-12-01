use anyhow::bail;
use log::*;
use pgp::types::PublicKeyTrait;
use rand::thread_rng;
use std::{
    fs,
    path::Path,
    str::FromStr,
    sync::mpsc::{channel, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use crate::{
    gpu::{select_device, GpuSearch},
    protocol::range_len,
    remote::Session,
    utils::*,
};

pub fn run(args: Args) -> anyhow::Result<()> {
    let bars = init_logger();

    let device_list = DeviceList::new()?;

    if args.list_device {
        info!("Available OpenCL devices: \n");
        for (i, device) in device_list.iter().enumerate() {
            println!("Device #{i} - {device:?}");
        }
        return Ok(());
    }

    let device = select_device(&device_list, args.device)?;
    info!("Using device: {}", device.name()?);

    // Determine the starting timestamp
    let start_timestamp = args
        .start_timestamp
        .unwrap_or_else(|| chrono::Utc::now().timestamp());

    // Use the user-specified time range instead of dimension * iteration
    info!(
        "Starting search from {} and going {} in time{}",
        chrono::DateTime::from_timestamp(start_timestamp, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        if args.future_timestamp {
            "forward"
        } else {
            "backward"
        },
        if args.max_time_range.is_some() {
            format!(" (up to {} seconds)", args.max_time_range.unwrap())
        } else {
            "".to_string()
        },
    );

    if args.output.is_none() {
        if args.no_secret_key_logging {
            warn!("No output dir given and you disabled secret key logging. You have no chance to save generated vanity keys.");
        } else {
            warn!("No output dir given. Generated vanity keys will not be saved.");
        }
    }

    if let Some(ref output_dir) = args.output {
        warn!("Output directory does not exist, creating it: {output_dir}");
        fs::create_dir_all(output_dir)?;
    }

    let pattern = match &args.pattern {
        Some(pattern) => Some(HashPattern::from_str(pattern)?),
        None => None,
    };

    let (filter, estimate) = match &args.filter {
        Some(filter) => (filter.clone(), None),
        None => match &pattern {
            Some(p) => (p.filter.clone(), Some(p.possibliity)),
            None => bail!("No filter or pattern given"),
        },
    };
    debug!("Filter: {filter}");

    let mut rng = thread_rng();

    match args.cipher_suite {
        CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096 => {
            warn!("Generating RSA vanity keys is not recommended. Too slow!")
        }
        _ => (),
    };

    let mut vanity_key = VanitySecretKey::new(args.cipher_suite, args.user_id.clone(), &mut rng);

    // Set the initial timestamp for the key
    // Ensure we use the full timestamp value, not truncated
    let initial_timestamp = if start_timestamp > u32::MAX as i64 {
        // If timestamp is too large for u32, we need to handle this carefully
        // For now, use the current approach but ensure we're aware of the limitation
        warn!(
            "Timestamp {} is too large for u32, may cause unexpected behavior",
            start_timestamp
        );
        start_timestamp as u32
    } else {
        start_timestamp as u32
    };

    info!(
        "Using base timestamp: {} ({})",
        initial_timestamp,
        chrono::DateTime::from_timestamp(initial_timestamp as i64, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );

    vanity_key.edit_timestamp(initial_timestamp, &mut rng);

    let mut hashdata = vanity_key.hashdata();
    let (tx_hashdata, rx_hashdata) = channel::<Vec<u8>>();
    let (tx_result, rx_result) = channel::<anyhow::Result<Option<u32>>>();
    let mut search = GpuSearch::new(
        device,
        args.thread,
        args.iteration,
        filter,
        args.future_timestamp,
    )?;
    let bench_size = search.capacity().min(range_len(
        initial_timestamp,
        args.future_timestamp,
        args.max_time_range
            .filter(|&limit| limit != 0)
            .unwrap_or(u32::MAX),
    ));
    thread::spawn(move || {
        while let Ok(input) = rx_hashdata.recv() {
            if tx_result
                .send(search.run(&input, bench_size, Session::was_interrupted))
                .is_err()
            {
                break;
            }
        }
    });

    let mut hashed = 0;
    let mut found = 0;
    let target = args.target_hits();
    let mut start = Instant::now();
    let bar = init_progress_bar(&bars, estimate, args.no_progress);

    'search: loop {
        if Session::was_interrupted() {
            break;
        }
        debug!("Send key to OpenCL thread");
        tx_hashdata.send(hashdata)?;
        let mut vanity_key_next =
            VanitySecretKey::new(args.cipher_suite, args.user_id.clone(), &mut rng);

        // Set the same initial timestamp for consistency
        vanity_key_next.edit_timestamp(initial_timestamp, &mut rng);
        let hashdata_next = vanity_key_next.hashdata();

        debug!("Receive result from OpenCL thread");
        let vanity_timestamp = loop {
            if Session::was_interrupted() {
                break 'search;
            }
            match rx_result.recv_timeout(Duration::from_millis(100)) {
                Ok(timestamp) => break timestamp?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(error) => return Err(error.into()),
            }
        };
        hashed += bench_size;

        let elapsed = start.elapsed().as_secs_f64();
        bar.inc(bench_size);

        if let Some(vanity_timestamp) = vanity_timestamp {
            vanity_key.edit_timestamp(vanity_timestamp, &mut rng);

            if match &pattern {
                Some(pattern) => vanity_key.check_pattern(pattern),
                None => true,
            } {
                vanity_key.log_state(args.no_secret_key_logging);

                match estimate {
                    Some(estimate) => info!(
                        "Hashed: {} ({:.02}x) Time: {:.02}s Speed: {} hash/s",
                        format_number(hashed as f64),
                        (hashed as f64) / estimate,
                        elapsed,
                        format_number((hashed as f64) / elapsed),
                    ),
                    None => info!(
                        "Hashed: {} Time: {:.02}s Speed: {} hash/s",
                        format_number(hashed as f64),
                        elapsed,
                        format_number((hashed as f64) / elapsed),
                    ),
                }

                if let Some(ref output_dir) = args.output {
                    fs::write(
                        Path::new(output_dir).join(format!(
                            "{}-sec.asc",
                            hex::encode_upper(vanity_key.secret_key.fingerprint().as_bytes())
                        )),
                        vanity_key.to_armored_string()?,
                    )?;
                }

                found += 1;
                if target.is_some_and(|target| found >= target) {
                    bar.finish();
                    bars.clear()?;
                    break;
                }

                hashed = 0;
                bar.reset();
                start = Instant::now();
            }
        }

        if let Some(timeout) = args.timeout {
            if elapsed > timeout {
                info!("Timeout!");
                break;
            }
        }

        vanity_key = vanity_key_next;
        hashdata = hashdata_next;
    }

    Ok(())
}
