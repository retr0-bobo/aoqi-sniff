//! air_hook.dll - a traffic monitoring plugin injected into the game client process.
//!
//! Layout:
//!   pe.rs         - PE header / import table walking (no C, no external deps)
//!   iat.rs        - IAT hook (VirtualProtect + pointer swap)
//!   hooks.rs      - ws2_32 send/recv/connect/closesocket hooks (the entry points)
//!   frame.rs      - game protocol framing (policy file, downlink frames, uplink XOR)
//!   amf3.rs       - AMF3 decoder (ByteArray.readObject) -> JSON
//!   amf3_edit.rs  - structural AMF3 decode/encode for Intercept edits
//!   intercept.rs  - Burp-style hold / forward / drop / edit
//!   logger.rs     - event queue -> writer thread -> jsonl + per-socket .bin + UI feed
//!   server.rs     - 127.0.0.1:17890 HTTP + SSE serving the embedded web UI
//!
//! On load: spawns a worker thread (never do work in DllMain), starts the UI server
//! and installs the IAT hooks.

pub mod amf3;
pub mod amf3_edit;
pub mod frame;
pub mod intercept;
mod hooks;
mod iat;
mod logger;
mod pe;
mod server;

use std::thread;

use windows_sys::Win32::Foundation::{BOOL, HMODULE, TRUE};

const DLL_PROCESS_ATTACH: u32 = 1;

#[no_mangle]
extern "system" fn DllMain(_hmod: HMODULE, reason: u32, _reserved: *mut core::ffi::c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        // Loader lock: only spawn a thread here.
        let _ = thread::Builder::new()
            .name("air-hook-init".into())
            .spawn(|| {
                logger::init();
                logger::log_status("loaded", "");
                match server::start() {
                    Some(a) => logger::log_status("ui", format!("http://{a}/")),
                    None => logger::log_status("warn", format!("ui port {} busy", server::PORT)),
                }
                hooks::install();
            });
    }
    TRUE
}
