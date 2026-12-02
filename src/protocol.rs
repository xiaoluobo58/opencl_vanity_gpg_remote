use std::io::{ErrorKind, Read, Write};

use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const VERSION: u32 = 3;
pub const MAX_INPUT: usize = 768;
pub const MAX_BATCH_KEYS: usize = 128;
pub const MAX_FRAME: usize = 4096 + MAX_BATCH_KEYS * (MAX_INPUT.div_ceil(3) * 4 + 3);
#[cfg(feature = "controller")]
pub const DEFAULT_COUNT: u64 = 1 << 29;
pub const WINDOW: usize = 64;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Hello {
        version: u32,
    },
    Start {
        device: Option<usize>,
        thread: Option<usize>,
        iteration: usize,
        future: bool,
        pattern: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_shutdown: bool,
    },
    Search(SearchBatch),
    Shutdown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBatch {
    pub id: u64,
    // RFC 9580 v4 fingerprint preimages, including their public-key packet headers.
    #[serde(with = "public_inputs")]
    pub public_inputs: Vec<Vec<u8>>,
    pub count: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Hello {
        version: u32,
        devices: Vec<String>,
    },
    Ready,
    Result {
        id: u64,
        timestamps: Vec<Option<u32>>,
    },
    ShutdownAccepted,
}

#[cfg(feature = "opencl")]
impl SearchBatch {
    pub fn validate(&self, future: bool) -> Result<()> {
        ensure!(
            (1..=MAX_BATCH_KEYS).contains(&self.public_inputs.len()),
            "Invalid search batch size"
        );
        for input in &self.public_inputs {
            validate_public_input(input)?;
            ensure!(
                (1..=range_len(timestamp(input), future, u32::MAX)).contains(&self.count),
                "Invalid timestamp interval"
            );
        }
        Ok(())
    }
}

mod public_inputs {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    use super::{MAX_BATCH_KEYS, MAX_INPUT};

    pub fn serialize<S: Serializer>(inputs: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(inputs.iter().map(|input| STANDARD.encode(input)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let encoded = Vec::<&str>::deserialize(deserializer)?;
        if !(1..=MAX_BATCH_KEYS).contains(&encoded.len()) {
            return Err(D::Error::custom("Invalid search batch size"));
        }
        encoded
            .into_iter()
            .map(|input| {
                if input.len() > MAX_INPUT.div_ceil(3) * 4 {
                    return Err(D::Error::custom(
                        "Public fingerprint input exceeds size limit",
                    ));
                }
                STANDARD.decode(input).map_err(D::Error::custom)
            })
            .collect()
    }
}

pub fn validate_public_input(input: &[u8]) -> Result<()> {
    ensure!(
        (10..=MAX_INPUT).contains(&input.len())
            && input[0] == 0x99
            && input[3] == 4
            && usize::from(u16::from_be_bytes([input[1], input[2]])) + 3 == input.len(),
        "Invalid OpenPGP v4 public fingerprint input"
    );
    Ok(())
}

#[cfg(feature = "opencl")]
pub fn timestamp(input: &[u8]) -> u32 {
    u32::from_be_bytes(input[4..8].try_into().unwrap())
}

pub fn set_timestamp(input: &mut [u8], timestamp: u32) {
    input[4..8].copy_from_slice(&timestamp.to_be_bytes());
}

pub fn range_len(base: u32, future: bool, max_offset: u32) -> u64 {
    let bound = if future { u32::MAX - base } else { base };
    u64::from(bound.min(max_offset)) + 1
}

pub fn send(writer: &mut impl Write, message: &impl Serialize) -> Result<()> {
    let payload = serde_json::to_vec(message)?;
    ensure!(
        payload.len() <= MAX_FRAME,
        "Protocol message exceeds size limit"
    );
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub fn receive<T: DeserializeOwned>(reader: &mut impl Read) -> Result<Option<T>> {
    let mut header = [0; 4];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    reader
        .read_exact(&mut header[1..])
        .context("Incomplete protocol header")?;
    let size = u32::from_be_bytes(header) as usize;
    ensure!(
        (1..=MAX_FRAME).contains(&size),
        "Invalid protocol message size"
    );
    let mut payload = vec![0; size];
    reader
        .read_exact(&mut payload)
        .context("Incomplete protocol message")?;
    Ok(Some(
        serde_json::from_slice(&payload).context("Invalid protocol message")?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_length_and_legacy_timestamp_edges() {
        assert!(receive::<Reply>(&mut [0, 0, 0, 0].as_slice()).is_err());
        assert!(receive::<Reply>(&mut ((MAX_FRAME + 1) as u32).to_be_bytes().as_slice()).is_err());
        assert!(receive::<Reply>(&mut [0, 0, 0].as_slice()).is_err());
        assert!(receive::<Reply>(&mut b"".as_slice()).unwrap().is_none());
        assert_eq!(range_len(0, false, u32::MAX), 1);
        assert_eq!(range_len(u32::MAX, true, u32::MAX), 1);
        assert_eq!(range_len(100, false, 0), 1);
        assert_eq!(range_len(0, true, u32::MAX), 1 << 32);
    }
}
