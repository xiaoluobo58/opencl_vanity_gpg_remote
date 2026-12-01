use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    process::Command,
    ptr, slice,
};

use anyhow::{ensure, Context, Result};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0},
    System::{
        Console::{
            ReadConsoleInputW, WriteConsoleW, INPUT_RECORD, KEY_EVENT, LEFT_CTRL_PRESSED,
            RIGHT_CTRL_PRESSED,
        },
        DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard},
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        Ole::CF_UNICODETEXT,
        Threading::{
            CreateEventW, OpenEventW, SetEvent, WaitForMultipleObjects, INFINITE,
            SYNCHRONIZATION_SYNCHRONIZE,
        },
    },
};

pub const ASKPASS_EVENT: &str = "OPENCL_VANITY_GPG_ASKPASS_EVENT";
const MAX_ASKPASS_BYTES: usize = 1023;

pub struct Askpass(OwnedHandle);

impl Askpass {
    pub fn configure(command: &mut Command) -> Result<Self> {
        let name = format!(r"Local\opencl-vanity-gpg-{:032x}", rand::random::<u128>());
        let wide_name = wide_string(OsStr::new(&name));
        let event = event_handle(unsafe { CreateEventW(ptr::null(), 1, 0, wide_name.as_ptr()) })
            .context("无法启动 Windows SSH 密码提示")?;
        command
            .env("SSH_ASKPASS", env::current_exe()?)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ASKPASS_EVENT, &name);
        Ok(Self(event))
    }
}

impl Drop for Askpass {
    fn drop(&mut self) {
        // Wake a prompt on timeout or Ctrl+C before closing the SSH process.
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

pub fn askpass(event: OsString) -> Result<()> {
    let name = wide_string(&event);
    let cancel =
        event_handle(unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) })?;
    // OpenSSH owns all three standard handles. Its prompt must use the attached console.
    let input = File::open(r"\\.\CONIN$").context("无法读取 Windows 控制台输入")?;
    let output = OpenOptions::new().write(true).open(r"\\.\CONOUT$")?;
    let prompt = env::args_os().nth(1).unwrap_or_default();
    let prompt: String = prompt
        .to_string_lossy()
        .chars()
        .filter(|ch| matches!(ch, '\r' | '\n' | '\t') || !ch.is_control())
        .collect();
    write_console(&output, &prompt)?;
    let response = read_response(&input, &cancel);
    write_console(&output, "\r\n")?;
    let response = response?;
    ensure!(response.len() <= MAX_ASKPASS_BYTES, "SSH 输入过长");
    // Only OpenSSH reads this private stdout pipe.
    io::stdout().lock().write_all(response.as_bytes())?;
    Ok(())
}

fn read_response(input: &File, cancel: &OwnedHandle) -> Result<String> {
    let handles = [cancel.as_raw_handle(), input.as_raw_handle()];
    let mut response = Vec::new();
    loop {
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
            WAIT_OBJECT_0 => anyhow::bail!("SSH 输入已取消"),
            result if result == WAIT_OBJECT_0 + 1 => {}
            _ => return Err(io::Error::last_os_error().into()),
        }
        let mut record = INPUT_RECORD::default();
        let mut count = 0;
        if unsafe { ReadConsoleInputW(handles[1], &mut record, 1, &mut count) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if count == 0 || u32::from(record.EventType) != KEY_EVENT {
            continue;
        }
        let key = unsafe { record.Event.KeyEvent };
        if key.bKeyDown == 0 {
            continue;
        }
        let character = unsafe { key.uChar.UnicodeChar };
        let ctrl = key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0;
        match character {
            3 | 27 => anyhow::bail!("SSH 输入已取消"),
            13 => return String::from_utf16(&response).context("SSH 输入包含无效字符"),
            8 => {
                for _ in 0..key.wRepeatCount {
                    if response
                        .pop()
                        .is_some_and(|unit| (0xDC00..=0xDFFF).contains(&unit))
                        && response
                            .last()
                            .is_some_and(|unit| (0xD800..=0xDBFF).contains(unit))
                    {
                        response.pop();
                    }
                }
            }
            21 => response.clear(),
            _ if ctrl && key.wVirtualKeyCode == u16::from(b'V') && character < 32 => {
                if let Ok(text) = clipboard_text() {
                    let text = text.trim_end_matches(['\r', '\n']);
                    if !text.chars().any(char::is_control) {
                        response.extend(text.encode_utf16());
                    }
                }
            }
            32.. => response.extend(std::iter::repeat_n(
                character,
                usize::from(key.wRepeatCount),
            )),
            _ => {}
        }
    }
}

fn wide_string(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn event_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

fn write_console(output: &File, text: &str) -> io::Result<()> {
    let text: Vec<_> = text.encode_utf16().collect();
    let mut written = 0;
    if unsafe {
        WriteConsoleW(
            output.as_raw_handle(),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            ptr::null(),
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn clipboard_text() -> io::Result<String> {
    unsafe {
        if OpenClipboard(ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let data = GetClipboardData(u32::from(CF_UNICODETEXT));
        let result = if data.is_null() {
            Err(io::Error::last_os_error())
        } else {
            let data_ptr = GlobalLock(data).cast::<u16>();
            if data_ptr.is_null() {
                Err(io::Error::last_os_error())
            } else {
                let units = slice::from_raw_parts(data_ptr, GlobalSize(data) / size_of::<u16>());
                let end = units
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(units.len());
                let text = String::from_utf16_lossy(&units[..end]);
                GlobalUnlock(data);
                Ok(text)
            }
        };
        CloseClipboard();
        result
    }
}
