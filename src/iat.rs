//! IAT hooking: swap one import slot, keep the original target.

use core::ffi::c_void;
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};

/// One swapped import slot (kept for the status log).
pub struct IatHook {
    pub slot: *mut *mut c_void,
    pub original: *mut c_void,
}

/// Replace `slot` with `target`. `publish` receives the original target *before*
/// the slot is swapped, so hook bodies can never observe a null "original".
/// The pointer write is naturally atomic on x64 (aligned 8 bytes).
///
/// # Safety
/// `slot` must point into a mapped, readable import table of the current process,
/// and `target` must have the same signature as the original function.
pub unsafe fn hook_with(
    slot: *mut *mut c_void,
    target: *mut c_void,
    publish: impl FnOnce(*mut c_void),
) -> IatHook {
    let mut old: u32 = 0;
    VirtualProtect(
        slot as *const c_void,
        core::mem::size_of::<*mut c_void>(),
        PAGE_READWRITE,
        &mut old,
    );
    let original = slot.read();
    publish(original);
    slot.write(target);
    let mut tmp: u32 = 0;
    VirtualProtect(
        slot as *const c_void,
        core::mem::size_of::<*mut c_void>(),
        old,
        &mut tmp,
    );
    IatHook { slot, original }
}
