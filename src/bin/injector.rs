//! air-hook-injector.exe <pid | process-name> [path-to-air_hook.dll]
//!
//! Loads the DLL with CreateRemoteThread(LoadLibraryW). Default DLL: air_hook.dll next to
//! this exe. Run from an elevated shell if the target process was started elevated.

use core::ffi::c_void;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, OpenProcess, WaitForSingleObject,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

type ThreadStart = unsafe extern "system" fn(*mut c_void) -> u32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn find_pid_by_name(name: &str) -> Option<u32> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let exe = String::from_utf16_lossy(&pe.szExeFile)
                    .trim_end_matches('\0')
                    .to_string();
                if exe.eq_ignore_ascii_case(name) {
                    found = Some(pe.th32ProcessID);
                    break;
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(target) = args.first().map(String::as_str) else {
        eprintln!("usage: air-hook-injector.exe <pid | process-name> [path-to-air_hook.dll]");
        std::process::exit(1);
    };
    let pid = match target.parse::<u32>() {
        Ok(p) => p,
        Err(_) => match find_pid_by_name(target) {
            Some(p) => p,
            None => {
                eprintln!("process not found: {target}");
                std::process::exit(2);
            }
        },
    };

    let dll: PathBuf = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().map(|e| e.with_file_name("air_hook.dll")).unwrap_or_else(|_| PathBuf::from("air_hook.dll")));
    let dll = std::fs::canonicalize(&dll).unwrap_or(dll);
    if !dll.exists() {
        eprintln!("dll not found: {}", dll.display());
        std::process::exit(2);
    }

    unsafe {
        let access = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE;
        let h = OpenProcess(access, 0, pid);
        if h == 0 {
            eprintln!("OpenProcess({pid}) failed: {} (run as administrator?)", GetLastError());
            std::process::exit(3);
        }

        let path = wide(&dll.to_string_lossy());
        let bytes = path.len() * 2;
        let remote = VirtualAllocEx(
            h,
            core::ptr::null(),
            bytes,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        if remote.is_null() {
            eprintln!("VirtualAllocEx failed: {}", GetLastError());
            std::process::exit(4);
        }
        let mut written = 0usize;
        let ok = windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory(
            h,
            remote,
            path.as_ptr() as *const c_void,
            bytes,
            &mut written,
        );
        if ok == 0 || written != bytes {
            eprintln!("WriteProcessMemory failed: {}", GetLastError());
            std::process::exit(5);
        }

        let k32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let load_library = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr())
            .expect("LoadLibraryW");
        let start: ThreadStart = core::mem::transmute(load_library);

        let tid = CreateRemoteThread(
            h,
            core::ptr::null(),
            0,
            Some(start),
            remote,
            0,
            core::ptr::null_mut(),
        );
        if tid == 0 {
            eprintln!("CreateRemoteThread failed: {}", GetLastError());
            std::process::exit(6);
        }
        WaitForSingleObject(tid, 10_000);
        let mut exit = 0u32;
        GetExitCodeThread(tid, &mut exit);
        CloseHandle(tid);
        VirtualAllocEx(
            h,
            remote,
            0,
            MEM_RELEASE,
            0,
        );
        CloseHandle(h);
        if exit == 0 {
            eprintln!("LoadLibraryW returned NULL in target (wrong arch / dependency missing?)");
            std::process::exit(7);
        }
        println!("injected {} into pid {pid} (LoadLibraryW -> {:#x})", dll.display(), exit);
    }
}