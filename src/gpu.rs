use std::collections::HashMap;

use anyhow::{ensure, Result};
use ocl::{
    core::{DeviceInfo, DeviceInfoResult},
    Buffer, Device, Platform, ProQue,
};

#[cfg(feature = "controller")]
use crate::protocol::range_len;
use crate::{
    protocol::{set_timestamp, timestamp},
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
    iteration: usize,
    filter: String,
    future: bool,
    programs: HashMap<(usize, bool), ProQue>,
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
        Ok(Self {
            device,
            platform,
            threads,
            iteration,
            filter,
            future,
            programs: HashMap::new(),
        })
    }

    #[cfg(feature = "controller")]
    pub fn capacity(&self) -> u64 {
        (self.threads as u64).saturating_mul(self.iteration as u64)
    }

    #[cfg(feature = "controller")]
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
            // u32::MAX is reserved as the no-match marker for a relative offset.
            let size = (count - done).min(self.capacity()).min(u32::MAX as u64);
            let words = manually_prepare_sha1(&input);
            let mut result = [u32::MAX];
            self.dispatch(&words, size, self.threads.min(size as usize), &mut result)?;
            if result[0] != u32::MAX {
                let offset = result[0];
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

    pub fn run_batch(
        &mut self,
        mut inputs: Vec<Vec<u8>>,
        count: u64,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<Option<u32>>> {
        let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
        let bases: Vec<_> = inputs.iter().map(|input| timestamp(input)).collect();
        for (index, input) in inputs.iter().enumerate() {
            let chunks = (input.len() + 9).div_ceil(64);
            groups.entry(chunks).or_default().push(index);
        }

        let mut hits = vec![None; inputs.len()];
        for (chunks, indices) in groups {
            for group in indices.chunks(self.threads) {
                let work_items = self.threads / group.len();
                let capacity = (work_items as u64)
                    .saturating_mul(self.iteration as u64)
                    .min(u64::from(u32::MAX));

                let mut unfinished = group.to_vec();
                let mut words = Vec::with_capacity(group.len() * chunks * 16);
                let mut results = Vec::with_capacity(group.len());
                let mut done = 0;
                while !unfinished.is_empty() && done < count {
                    if cancelled() {
                        return Ok(hits);
                    }
                    let size = (count - done).min(capacity);
                    words.clear();
                    for &index in &unfinished {
                        let start = if self.future {
                            bases[index] + done as u32
                        } else {
                            bases[index] - done as u32
                        };
                        set_timestamp(&mut inputs[index], start);
                        words.extend(manually_prepare_sha1(&inputs[index]));
                    }
                    results.resize(unfinished.len(), u32::MAX);
                    self.dispatch(&words, size, work_items.min(size as usize), &mut results)?;
                    let mut offsets = results.iter().copied();
                    unfinished.retain(|&index| {
                        let offset = offsets.next().unwrap();
                        if offset == u32::MAX {
                            return true;
                        }
                        let start = timestamp(&inputs[index]);
                        hits[index] = Some(if self.future {
                            start + offset
                        } else {
                            start - offset
                        });
                        false
                    });
                    done += size;
                }
            }
        }
        Ok(hits)
    }

    fn dispatch(
        &mut self,
        words: &[u32],
        count: u64,
        work_items: usize,
        results: &mut [u32],
    ) -> Result<()> {
        use std::collections::hash_map::Entry;

        let keys = results.len();
        let chunks = words.len() / (16 * keys);
        let batch = keys > 1;
        let queue = match self.programs.entry((chunks, batch)) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(
                ProQue::builder()
                    .src(include_str!("shader.cl").replace(
                        "#define __INJECTS__",
                        &format!(
                            "#define FILTER(h) ({})\n#define CHUNK ({chunks})\n#define FUTURE_MODE ({})\n#define BATCH_MODE ({})",
                            self.filter, u8::from(self.future), u8::from(batch)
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
            .copy_host_slice(words)
            .build()?;
        let result = Buffer::<u32>::builder()
            .queue(queue.queue().clone())
            .len(keys)
            .fill_val(u32::MAX)
            .build()?;
        let mut kernel = queue.kernel_builder("vanity_sha1");
        if batch {
            kernel.global_work_size([work_items, keys]);
        } else {
            kernel.global_work_size(work_items);
        }
        let kernel = kernel.arg(&input).arg(&result).arg(count).build()?;

        // Input and output sizes and the search interval were validated before dispatch.
        unsafe {
            kernel.enq()?;
        }
        result.read(&mut *results).enq()?;
        ensure!(
            results
                .iter()
                .all(|&offset| offset == u32::MAX || u64::from(offset) < count),
            "GPU returned an out-of-range offset"
        );
        Ok(())
    }
}
