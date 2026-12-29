//! Minimal PE32+ parsing over the in-memory image of the main executable:
//! just enough to locate an import-address-table slot for `dll!func`.

pub struct Pe {
    pub base: *mut u8,
}

// SAFETY: only read after the image is mapped, which it always is.
unsafe impl Send for Pe {}
unsafe impl Sync for Pe {}

unsafe fn u16at(p: *const u8) -> u16 {
    (p as *const u16).read_unaligned()
}
unsafe fn u32at(p: *const u8) -> u32 {
    (p as *const u32).read_unaligned()
}

/// Parse headers of `base`. Returns None if it does not look like a PE32+ image.
pub unsafe fn parse(base: *mut u8) -> Option<Pe> {
    if u16at(base) != 0x5A4D {
        return None;
    }
    let nt = base.add(u32at(base.add(0x3C)) as usize);
    if u32at(nt) != 0x0000_4550 {
        return None;
    }
    let opt = nt.add(24);
    if u16at(opt) != 0x20B {
        return None; // PE32+ only
    }
    Some(Pe { base })
}

impl Pe {
    /// Virtual address of an RVA.
    pub fn rva(&self, rva: u32) -> *mut u8 {
        unsafe { self.base.add(rva as usize) }
    }

    /// (RVA, size) of the import directory (data directory index 1), or (0, 0) if absent.
    pub fn import_dir(&self) -> (u32, u32) {
        unsafe {
            let nt = self.base.add(u32at(self.base.add(0x3C)) as usize);
            let opt = nt.add(24);
            // PE32+: NumberOfRvaAndSizes at opt+108, data dirs at opt+112.
            let n = u32at(opt.add(108));
            if n < 2 {
                return (0, 0);
            }
            (u32at(opt.add(112 + 8)), u32at(opt.add(112 + 12)))
        }
    }
}

/// Returns (FirstThunk slot VA for `dll!func`) by walking the import table.
pub fn find_iat_slot(pe: &Pe, dll: &str, func: &str) -> Option<*mut *mut core::ffi::c_void> {
    unsafe {
        let (rva, _size) = pe.import_dir();
        if rva == 0 {
            return None;
        }
        let dll_lower = dll.to_ascii_lowercase();
        let mut desc = pe.rva(rva);
        loop {
            // IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
            let oft = u32at(desc);
            let name_rva = u32at(desc.add(12));
            let ft = u32at(desc.add(16));
            if name_rva == 0 && ft == 0 {
                break;
            }
            let name = cstr(pe.rva(name_rva));
            let name_lower = name.to_ascii_lowercase();
            // Compare ignoring extension: "ws2_32.dll" vs "ws2_32"
            let stem = |s: &str| s.strip_suffix(".dll").unwrap_or(s).to_string();
            if stem(&name_lower) == stem(&dll_lower) {
                let thunk = pe.rva(if oft != 0 { oft } else { ft });
                let slot = pe.rva(ft);
                let mut i = 0usize;
                loop {
                    let t = (thunk.add(i * 8) as *const u64).read_unaligned();
                    if t == 0 {
                        break;
                    }
                    if t & (1 << 63) == 0 {
                        // by name: IMAGE_IMPORT_BY_NAME { Hint: u16, Name: cstr }
                        let fname = cstr(pe.rva(t as u32).add(2));
                        if fname.eq_ignore_ascii_case(func) {
                            return Some(slot.add(i * 8) as *mut *mut core::ffi::c_void);
                        }
                    }
                    i += 1;
                }
            }
            desc = desc.add(20);
        }
        None
    }
}

unsafe fn cstr(p: *const u8) -> String {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(p, n)).into_owned()
}
