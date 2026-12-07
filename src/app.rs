//! Starts Phoenix suspended, finds the access read in its image, and patches it.

use std::ffi::{OsStr, OsString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::null;
use std::time::Duration;

use endcord_sigscan::{Image, Layout, Manifest, XrefIndex};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtectEx};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

use crate::Log;

const MANIFEST: &str = include_str!("../manifest.json");
const GATE: &str = "client.access.read";
const NO_GATE: [u8; 3] = [0xb0, 0x02, 0xc3];
const PAGE: usize = 0x1000;

pub fn run(exe: &Path, restart: bool, dry_run: bool, log: &mut Log) -> Result<(), String> {
    let running = running(exe);
    if !running.is_empty() {
        if restart {
            stop(&running, log)?;
        } else if !dry_run {
            return Err(format!("Discord is already running (pid {}); pass --restart to close it", running[0]));
        }
    }

    let process = Process::start(exe)?;
    log.line(&format!("Discord pid {}", process.pid));
    let result = open_gate(&process, log);
    let finished = process.finish(dry_run);
    if dry_run && finished.is_ok() {
        log.line("dry run: closed Discord");
    }
    result.and(finished)
}

fn open_gate(process: &Process, log: &mut Log) -> Result<(), String> {
    let base = image_base(process.handle.0)?;
    let bytes = read_image(process.handle.0, base)?;
    let mut image = Image::parse(&bytes, Layout::Mapped).map_err(|error| format!("Discord's image doesn't parse: {error}"))?;
    // The copy is relocated, so pointers in its data are relative to the address it was loaded at.
    image.image_base = base as u64;

    let index = XrefIndex::build(&image);
    let table = image.str_table();
    let manifest = Manifest::parse(MANIFEST).map_err(|error| format!("manifest.json doesn't parse: {error}"))?;
    let function = manifest
        .resolve_gates(&image, &index, &table, &[])
        .iter()
        .find(|gate| gate.name == GATE)
        .and_then(|gate| gate.outcome.found())
        .ok_or_else(|| format!("{GATE} didn't resolve in this Discord build"))?;

    let address = base + function.begin as usize;
    let already = patch(process.handle.0, address)?;
    log.line(&format!("{GATE} at {address:#x}: {}", if already { "already open" } else { "patched (mov al, 2; ret)" }));
    Ok(())
}

fn read_image(process: HANDLE, base: usize) -> Result<Vec<u8>, String> {
    let mut headers = vec![0u8; PAGE];
    read_memory(process, base, &mut headers)?;
    if headers.get(..2) != Some(b"MZ") {
        return Err("Discord's image doesn't start with MZ".into());
    }
    let pe = u32_at(&headers, 0x3c).ok_or("Discord's PE header is truncated")? as usize;
    if headers.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("Discord's image has no PE signature".into());
    }
    let sections = u16_at(&headers, pe + 6).ok_or("Discord's PE header is truncated")? as usize;
    let optional_size = u16_at(&headers, pe + 20).ok_or("Discord's PE header is truncated")? as usize;
    let optional = pe + 24;
    let image_size = u32_at(&headers, optional + 56).ok_or("Discord's PE header is truncated")? as usize;
    let header_size = u32_at(&headers, optional + 60).ok_or("Discord's PE header is truncated")? as usize;
    let table = optional + optional_size;
    let table_end = table.checked_add(sections * 40).ok_or("Discord's section table is too large")?;
    if headers.get(table..table_end).is_none() {
        return Err("Discord's section table doesn't fit in its headers".into());
    }
    if image_size == 0 {
        return Err("Discord's image has no size".into());
    }

    let mut bytes = vec![0u8; image_size];
    let copy = header_size.max(table_end).min(image_size).min(headers.len());
    bytes[..copy].copy_from_slice(&headers[..copy]);
    for index in 0..sections {
        let header = table + index * 40;
        let virtual_size = u32_at(&headers, header + 8).ok_or("Discord's section table is truncated")? as usize;
        let rva = u32_at(&headers, header + 12).ok_or("Discord's section table is truncated")? as usize;
        let raw_size = u32_at(&headers, header + 16).ok_or("Discord's section table is truncated")? as usize;
        let size = if virtual_size == 0 { raw_size } else { virtual_size };
        let end = rva.checked_add(size).ok_or("a section's range overflows")?;
        if end > image_size {
            return Err(format!("section {index} ends past Discord's image"));
        }
        read_memory(process, base + rva, &mut bytes[rva..end])?;
    }
    Ok(bytes)
}

fn patch(process: HANDLE, address: usize) -> Result<bool, String> {
    let mut current = [0u8; NO_GATE.len()];
    read_memory(process, address, &mut current)?;
    if current == NO_GATE {
        return Ok(true);
    }

    let start = address & !(PAGE - 1);
    let end = (address + NO_GATE.len() + PAGE - 1) & !(PAGE - 1);
    let size = end - start;
    let mut old = 0u32;
    if unsafe { VirtualProtectEx(process, start as *const c_void, size, PAGE_EXECUTE_READWRITE, &mut old) } == 0 {
        return Err(format!("VirtualProtectEx({address:#x}): {}", std::io::Error::last_os_error()));
    }
    let mut written = 0usize;
    let wrote = unsafe { WriteProcessMemory(process, address as *const c_void, NO_GATE.as_ptr() as *const c_void, NO_GATE.len(), &mut written) };
    let mut ignored = 0u32;
    unsafe { VirtualProtectEx(process, start as *const c_void, size, old, &mut ignored) };
    if wrote == 0 || written != NO_GATE.len() {
        return Err(format!("WriteProcessMemory({address:#x}): {}", std::io::Error::last_os_error()));
    }
    if unsafe { FlushInstructionCache(process, address as *const c_void, NO_GATE.len()) } == 0 {
        return Err(format!("FlushInstructionCache({address:#x}): {}", std::io::Error::last_os_error()));
    }
    Ok(false)
}

fn read_memory(process: HANDLE, address: usize, buffer: &mut [u8]) -> Result<(), String> {
    if buffer.is_empty() {
        return Ok(());
    }
    let mut read = 0usize;
    let ok = unsafe { ReadProcessMemory(process, address as *const c_void, buffer.as_mut_ptr() as *mut c_void, buffer.len(), &mut read) };
    if ok == 0 || read != buffer.len() {
        return Err(format!("couldn't read {address:#x} in Discord: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn image_base(process: HANDLE) -> Result<usize, String> {
    let ntdll = wide(OsStr::new("ntdll.dll"));
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    if module.is_null() {
        return Err("ntdll.dll isn't loaded".into());
    }
    let address =
        unsafe { GetProcAddress(module, c"NtQueryInformationProcess".as_ptr() as *const u8) }.ok_or("ntdll.dll doesn't have NtQueryInformationProcess")?;
    let query: unsafe extern "system" fn(HANDLE, i32, *mut c_void, u32, *mut u32) -> i32 = unsafe { std::mem::transmute(address) };

    let mut info: PROCESS_BASIC_INFORMATION = unsafe { zeroed() };
    let mut returned = 0u32;
    let status =
        unsafe { query(process, 0, &mut info as *mut PROCESS_BASIC_INFORMATION as *mut c_void, size_of::<PROCESS_BASIC_INFORMATION>() as u32, &mut returned) };
    if status < 0 {
        return Err(format!("NtQueryInformationProcess: {status:#x}"));
    }

    // PEB.ImageBaseAddress on x64
    let mut base = [0u8; 8];
    read_memory(process, info.PebBaseAddress as usize + 0x10, &mut base)?;
    usize::try_from(u64::from_le_bytes(base)).map_err(|_| "Discord's image base doesn't fit in a pointer".into())
}

fn running(exe: &Path) -> Vec<u32> {
    let Some(name) = exe.file_name().map(|name| name.to_string_lossy().to_lowercase()) else {
        return Vec::new();
    };
    let wanted = std::path::absolute(exe).unwrap_or_else(|_| exe.to_path_buf()).to_string_lossy().to_lowercase();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let snapshot = Handle(snapshot);
    let mut found = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while more {
        let length = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
        if OsString::from_wide(&entry.szExeFile[..length]).to_string_lossy().to_lowercase() == name
            && image_path(entry.th32ProcessID).is_some_and(|path| path.to_string_lossy().to_lowercase() == wanted)
        {
            found.push(entry.th32ProcessID);
        }
        more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    found
}

fn image_path(pid: u32) -> Option<std::path::PathBuf> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let mut buffer = vec![0u16; 1024];
    let mut length = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut length) } == 0 {
        return None;
    }
    Some(std::path::PathBuf::from(OsString::from_wide(&buffer[..length as usize])))
}

fn stop(pids: &[u32], log: &mut Log) -> Result<(), String> {
    for &pid in pids {
        let process = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if process.is_null() {
            return Err(format!("couldn't open Discord pid {pid}: {}", std::io::Error::last_os_error()));
        }
        let process = Handle(process);
        unsafe { TerminateProcess(process.0, 0) };
        if unsafe { WaitForSingleObject(process.0, 10_000) } != WAIT_OBJECT_0 {
            return Err(format!("Discord pid {pid} didn't close"));
        }
        log.line(&format!("closed Discord pid {pid}"));
    }
    std::thread::sleep(Duration::from_millis(500));
    Ok(())
}

struct Process {
    handle: Handle,
    thread: Handle,
    pid: u32,
    finished: bool,
}

impl Process {
    fn start(exe: &Path) -> Result<Self, String> {
        let exe = std::path::absolute(exe).map_err(|error| format!("{}: {error}", exe.display()))?;
        if !exe.is_file() {
            return Err(format!("{} doesn't exist", exe.display()));
        }
        let application = wide(exe.as_os_str());
        let mut command = Vec::with_capacity(application.len() + 2);
        command.push(u16::from(b'"'));
        command.extend(exe.as_os_str().encode_wide());
        command.push(u16::from(b'"'));
        command.push(0);
        let directory = exe.parent().map(|parent| wide(parent.as_os_str()));

        let mut startup: STARTUPINFOW = unsafe { zeroed() };
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_SUSPENDED,
                null(),
                directory.as_ref().map_or(null(), |dir| dir.as_ptr()),
                &startup,
                &mut info,
            )
        };
        if created == 0 {
            return Err(format!("couldn't start Discord: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { handle: Handle(info.hProcess), thread: Handle(info.hThread), pid: info.dwProcessId, finished: false })
    }

    fn finish(mut self, dry_run: bool) -> Result<(), String> {
        if dry_run {
            if unsafe { TerminateProcess(self.handle.0, 0) } == 0 {
                return Err(format!("couldn't close Discord: {}", std::io::Error::last_os_error()));
            }
            unsafe { WaitForSingleObject(self.handle.0, 10_000) };
            self.finished = true;
            return Ok(());
        }
        if unsafe { ResumeThread(self.thread.0) } == u32::MAX {
            return Err(format!("couldn't resume Discord: {}", std::io::Error::last_os_error()));
        }
        self.finished = true;
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.finished {
            unsafe {
                TerminateProcess(self.handle.0, 0);
                WaitForSingleObject(self.handle.0, 5_000);
            }
        }
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2)?.try_into().ok().map(u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4)?.try_into().ok().map(u32::from_le_bytes)
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_has_the_access_read() {
        let manifest = Manifest::parse(MANIFEST).unwrap();
        assert!(manifest.locators.is_empty());
        assert_eq!(manifest.gates.len(), 2);
        assert_eq!(manifest.gates[1].name, GATE);
        assert_eq!(manifest.gates[1].via_stub.as_ref().unwrap().caller, "client.access.page");
    }
}
