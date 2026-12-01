use std::collections::HashMap;

use anyhow::{ensure, Result};
use ocl::{
    core::{DeviceInfo, DeviceInfoResult},
    Buffer, Device, Platform, ProQue,
};

use crate::{
    protocol::{range_len, set_timestamp, timestamp},
    utils::{manually_prepare_sha1, DeviceList},
};

pub fn select_device(devices: &DeviceList, index: Option<usize>) -> Result<Device> {
    if let Some(index) = index {
        return devices
            .get(index)
            .map(|entry| entry.device)
            .ok_or_else(|| anyhow::anyhow!("OpenCL device #{index} does not exist"));
    }
    Ok(Device::first(Platform::default())?)
}

pub struct GpuSearch {
    device: Device,
    platform: Platform,
    threads: usize,
    capacity: u64,
    filter: String,
    future: bool,
    programs: HashMap<usize, ProQue>,
}

impl GpuSearch {
    pub fn new(
        device: Device,
        threads: Option<usize>,
        iteration: usize,
        filter: String,
        future: bool,
    ) -> Result<Self> {
        let platform = match device.info(DeviceInfo::Platform)? {
            DeviceInfoResult::Platform(id) => Platform::new(id),
            _ => anyhow::bail!("Unable to query the OpenCL platform"),
        };
        let threads = match threads {
            Some(threads) => threads,
            None => match device.info(DeviceInfo::MaxWorkItemSizes)? {
                DeviceInfoResult::MaxWorkItemSizes(sizes) => sizes
                    .iter()
                    .take(2)
                    .copied()
                    .product::<usize>()
                    .max(1048576),
                _ => anyhow::bail!("Unable to query OpenCL device limits"),
            },
        };
        ensure!(
            threads > 0 && iteration > 0,
            "Threads and iterations must be positive"
        );
        // A dispatch reserves u32::MAX as the no-match marker for a relative offset.
        let capacity = (threads as u64).saturating_mul(iteration as u64);
        Ok(Self {
            device,
            platform,
            threads,
            capacity,
            filter,
            future,
            programs: HashMap::new(),
        })
    }

    #[cfg(feature = "controller")]
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn run(
        &mut self,
        public_input: &[u8],
        count: u64,
        cancelled: impl Fn() -> bool,
    ) -> Result<Option<u32>> {
        let base = timestamp(public_input);
        ensure!(
            count <= range_len(base, self.future, u32::MAX),
            "Invalid search range"
        );
        let mut input = public_input.to_vec();
        let mut done = 0;
        while done < count && !cancelled() {
            let start = if self.future {
                base + done as u32
            } else {
                base - done as u32
            };
            set_timestamp(&mut input, start);
            let size = (count - done).min(self.capacity).min(u32::MAX as u64);
            if let Some(offset) = self.dispatch(&input, size)? {
                return Ok(Some(if self.future {
                    start + offset
                } else {
                    start - offset
                }));
            }
            done += size;
        }
        Ok(None)
    }

    fn dispatch(&mut self, input: &[u8], count: u64) -> Result<Option<u32>> {
        use std::collections::hash_map::Entry;

        let words = manually_prepare_sha1(input);
        let chunks = words.len() / 16;
        let queue = match self.programs.entry(chunks) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(
                ProQue::builder()
                    .src(include_str!("shader.cl").replace(
                        "#define __INJECTS__",
                        &format!(
                            "#define FILTER(h) ({})\n#define CHUNK ({chunks})\n#define FUTURE_MODE ({})",
                            self.filter, u8::from(self.future)
                        ),
                    ))
                    .platform(self.platform)
                    .device(self.device)
                    .dims(self.threads)
                    .build()?,
            ),
        };

        let input = Buffer::<u32>::builder()
            .queue(queue.queue().clone())
            .len(words.len())
            .copy_host_slice(&words)
            .build()?;
        let result = Buffer::<u32>::builder()
            .queue(queue.queue().clone())
            .len(1)
            .fill_val(u32::MAX)
            .build()?;
        let work_items = self.threads.min(count as usize);
        let kernel = queue
            .kernel_builder("vanity_sha1")
            .global_work_size(work_items)
            .arg(&input)
            .arg(&result)
            .arg(count)
            .build()?;

        // Input and output sizes and the search interval were validated before dispatch.
        unsafe {
            kernel.enq()?;
        }
        let mut found = [u32::MAX];
        result.read(found.as_mut_slice()).enq()?;
        if found[0] == u32::MAX {
            return Ok(None);
        }
        ensure!(
            u64::from(found[0]) < count,
            "GPU returned an out-of-range offset"
        );
        Ok(Some(found[0]))
    }
}
