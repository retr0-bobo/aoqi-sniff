//! ws2_32 IAT hooks: the entry points for every game-protocol byte.
//!
//!   send        (uplink)   -> Event::Tx, Intercept hold when enabled
//!   recv        (downlink) -> Event::Rx, Intercept hold when enabled
//!   connect     -> peer address (Event::Connect)
//!   closesocket -> Event::Close, drop per-socket state
//!
//! The hooks are installed in the import table of the main module, so they do not depend on
//! any address inside the executable. The game socket is plaintext here; HTTPS sockets are
//! recognised by their first byte in frame::Stream and simply not framed.

use core::ffi::c_void;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

use crate::{iat, logger, logger::Event, pe};

type SendFn = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
type RecvFn = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
type ConnectFn = unsafe extern "system" fn(usize, *const u8, i32) -> i32;
type CloseFn = unsafe extern "system" fn(usize) -> i32;

static ORIG_SEND: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_RECV: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_CONNECT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ORIG_CLOSE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// The socket that carries the game protocol (set by the logger once a frame decodes on it).
/// Only traffic on this socket is held by Intercept.
pub static GAME_SOCK: AtomicUsize = AtomicUsize::new(0);

pub fn install() {
    unsafe {
        let base = GetModuleHandleW(core::ptr::null()) as *mut u8;
        let Some(pe) = pe::parse(base) else {
            logger::log_status("error", "main module is not a PE32+ image");
            return;
        };
        logger::log_status("info", format!("module base {:#x}", base as usize));

        let mut n = 0;
        macro_rules! hook_iat {
            ($dll:literal, $func:literal, $store:expr, $hook:expr) => {
                match pe::find_iat_slot(&pe, $dll, $func) {
                    Some(slot) => {
                        let h = iat::hook_with(slot, $hook as *mut c_void, |orig| {
                            $store.store(orig, Ordering::Release)
                        });
                        n += 1;
                        logger::log_status(
                            "iat",
                            format!("{}!{} slot={:#x} orig={:#x}", $dll, $func, h.slot as usize, h.original as usize),
                        );
                    }
                    None => logger::log_status("warn", format!("{}!{} not in IAT", $dll, $func)),
                }
            };
        }
        hook_iat!("ws2_32", "send", ORIG_SEND, hook_send);
        hook_iat!("ws2_32", "recv", ORIG_RECV, hook_recv);
        hook_iat!("ws2_32", "connect", ORIG_CONNECT, hook_connect);
        hook_iat!("ws2_32", "closesocket", ORIG_CLOSE, hook_closesocket);
        logger::log_status("info", format!("{n} IAT hooks installed"));
    }
}

// ---- hook bodies: copy bytes, enqueue, never block, never allocate heavily ----

unsafe fn copy(buf: *const u8, n: usize) -> Vec<u8> {
    if n == 0 || buf.is_null() {
        return Vec::new();
    }
    std::slice::from_raw_parts(buf, n).to_vec()
}

fn is_game(s: usize) -> bool {
    s == GAME_SOCK.load(Ordering::Acquire)
}

unsafe extern "system" fn hook_send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    let f: SendFn = core::mem::transmute(ORIG_SEND.load(Ordering::Acquire));
    // Intercept (tx): the chunk is held until the UI forwards (unchanged) or drops it.
    if len > 0 && is_game(s) && crate::intercept::tx_enabled() {
        let data = copy(buf, len as usize);
        return match crate::intercept::hold("tx", s, data) {
            None => len, // dropped: the game believes it was sent
            Some(out) => {
                let mut off = 0usize;
                while off < out.len() {
                    let n = f(s, out.as_ptr().add(off), (out.len() - off) as i32, flags);
                    if n <= 0 {
                        return n;
                    }
                    off += n as usize;
                }
                logger::push(Event::Tx(s, out));
                len
            }
        };
    }
    let r = f(s, buf, len, flags);
    if r > 0 {
        logger::push(Event::Tx(s, copy(buf, r as usize)));
    }
    r
}

unsafe extern "system" fn hook_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let f: RecvFn = core::mem::transmute(ORIG_RECV.load(Ordering::Acquire));
    // Intercept (rx): bytes left over from an edited (grown) chunk go out first, then the
    // next chunk from the socket is held until the UI forwards (possibly edited) or drops it.
    if len > 0 && is_game(s) && crate::intercept::rx_enabled() {
        if let Some(n) = crate::intercept::serve_stash(s, buf, len as usize) {
            logger::push(Event::Rx(s, copy(buf, n)));
            return n as i32;
        }
        loop {
            let r = f(s, buf, len, flags);
            if r <= 0 {
                if r == 0 {
                    logger::push(Event::Close(s));
                }
                return r;
            }
            let data = copy(buf, r as usize);
            match crate::intercept::hold("rx", s, data) {
                None => continue, // dropped: read on
                Some(out) => {
                    let n = out.len().min(len as usize);
                    std::ptr::copy_nonoverlapping(out.as_ptr(), buf, n);
                    crate::intercept::push_stash(s, &out[n..]);
                    logger::push(Event::Rx(s, out[..n].to_vec()));
                    return n as i32;
                }
            }
        }
    }
    let r = f(s, buf, len, flags);
    if r > 0 {
        logger::push(Event::Rx(s, copy(buf, r as usize)));
    } else if r == 0 {
        logger::push(Event::Close(s));
    }
    r
}

unsafe extern "system" fn hook_connect(s: usize, name: *const u8, _len: i32) -> i32 {
    if !name.is_null() {
        let family = (name as *const u16).read_unaligned();
        let peer = match family {
            2 => {
                // AF_INET: port(BE) at +2, IPv4 at +4
                let port = u16::from_be((name.add(2) as *const u16).read_unaligned());
                let ip = [name.add(4).read(), name.add(5).read(), name.add(6).read(), name.add(7).read()];
                format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
            }
            23 => {
                // AF_INET6: port(BE) at +2, IPv6 at +8
                let port = u16::from_be((name.add(2) as *const u16).read_unaligned());
                let mut b = [0u8; 16];
                std::ptr::copy_nonoverlapping(name.add(8), b.as_mut_ptr(), 16);
                format!("[{:x}]:{}", u128::from_be_bytes(b), port)
            }
            other => format!("af-{other}"),
        };
        logger::push(Event::Connect(s, peer));
    }
    let f: ConnectFn = core::mem::transmute(ORIG_CONNECT.load(Ordering::Acquire));
    f(s, name, _len)
}

unsafe extern "system" fn hook_closesocket(s: usize) -> i32 {
    logger::push(Event::Close(s));
    crate::intercept::forget_socket(s);
    let f: CloseFn = core::mem::transmute(ORIG_CLOSE.load(Ordering::Acquire));
    f(s)
}
