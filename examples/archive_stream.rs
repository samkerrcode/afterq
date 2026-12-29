//! Phase 2 demo (U1, archives and backups): seal a large stream to a file and open it again
//! in constant memory, then check the plaintext and the peak memory use.
//!
//! The plaintext is generated on the fly (it is never held in memory), sealed through
//! `afterq::io::SealWriter` into a file, and opened with `afterq::io::open_to_path`, the
//! verified path: the output appears under its final name only after the whole object has
//! been authenticated. The demo then compares the output with the generator, truncates the
//! sealed file to show that nothing is written at the destination, and reports the peak
//! resident memory, which must stay flat whatever the size.
//!
//! ```text
//! cargo run --release --example archive_stream               # 256 MiB
//! cargo run --release --example archive_stream -- --mib 4096 # the 4 GiB check, by hand
//! ```
//!
//! It needs twice the size in free space in the temporary directory, and exits with status
//! 1 if any check fails.
//!
//! > Experimental, unaudited. Don't use AfterQ to protect real data.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use afterq::io::{Overwrite, SealWriter, afterq_error, open_to_path};
use afterq::{Error, OpenPolicy, SealPolicy, SecretKey, Suite};
use afterq_examples::TempDir;

/// The most the resident set may grow while sealing and opening, whatever the size.
const RSS_BUDGET_MIB: u64 = 48;

fn main() -> ExitCode {
    let mut mib = 256u64;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next().and_then(|v| v.parse().ok())) {
            ("--mib", Some(v)) if v > 0 => mib = v,
            _ => {
                eprintln!("usage: archive_stream [--mib N]");
                return ExitCode::from(2);
            }
        }
    }
    println!("AfterQ Phase 2 demo: archive stream, {mib} MiB (experimental, unaudited)\n");
    // A fresh private directory, removed (with everything in it) when `dir` is dropped.
    let result = TempDir::new("afterq-archive")
        .map_err(|e| e.to_string())
        .and_then(|dir| demo(dir.path(), mib << 20));
    match result {
        Ok(()) => {
            println!("\nPASS");
            ExitCode::SUCCESS
        }
        Err(message) => {
            println!("\nFAIL: {message}");
            ExitCode::FAILURE
        }
    }
}

/// A deterministic stream of `len` bytes (xorshift), never held in memory. The bytes do
/// not depend on how the stream is read.
struct Generator {
    state: u64,
    word: [u8; 8],
    used: usize,
    left: u64,
}

impl Generator {
    fn new(len: u64) -> Self {
        Self {
            state: 0x9E37_79B9_7F4A_7C15,
            word: [0; 8],
            used: 8,
            left: len,
        }
    }
}

impl Read for Generator {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        for b in &mut buf[..n] {
            if self.used == 8 {
                self.state ^= self.state << 13;
                self.state ^= self.state >> 7;
                self.state ^= self.state << 17;
                self.word = self.state.to_le_bytes();
                self.used = 0;
            }
            *b = self.word[self.used];
            self.used += 1;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Resident memory in KiB: the peak so far where the platform reports one (Linux), else
/// the current value from `ps`.
fn rss_kib() -> Option<u64> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        return line.split_whitespace().nth(1)?.parse().ok();
    }
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Samples resident memory in the background and keeps the largest value.
struct PeakRss {
    peak: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl PeakRss {
    fn start() -> Self {
        let peak = Arc::new(AtomicU64::new(rss_kib().unwrap_or(0)));
        let stop = Arc::new(AtomicBool::new(false));
        let (p, s) = (Arc::clone(&peak), Arc::clone(&stop));
        let thread = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                if let Some(now) = rss_kib() {
                    p.fetch_max(now, Ordering::Relaxed);
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        Self {
            peak,
            stop,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let last = rss_kib().unwrap_or(0);
        self.peak.fetch_max(last, Ordering::Relaxed).max(last)
    }
}

fn check(what: &str, ok: bool) -> Result<(), String> {
    println!("  [{}] {what}", if ok { "ok" } else { "FAIL" });
    if ok { Ok(()) } else { Err(what.into()) }
}

fn rate(bytes: u64, d: Duration) -> String {
    format!(
        "{:.0} MiB/s",
        bytes as f64 / f64::from(1 << 20) / d.as_secs_f64()
    )
}

fn demo(dir: &Path, len: u64) -> Result<(), String> {
    let key = SecretKey::generate_for(Suite::Default).map_err(|e| e.to_string())?;
    let context = b"backups/host-7/2026-12-11";
    let sealed: PathBuf = dir.join("archive.pqe");
    let restored = dir.join("archive.restored");
    let baseline = rss_kib().unwrap_or(0);
    let peak = PeakRss::start();

    // Seal: generator -> SealWriter -> file.
    let start = Instant::now();
    let file = File::create(&sealed).map_err(|e| e.to_string())?;
    let mut writer = SealWriter::new(
        BufWriter::new(file),
        Suite::Default,
        &[key.public_key()],
        context,
        &SealPolicy::allow_experimental(),
    )
    .map_err(|e| e.to_string())?;
    io::copy(&mut Generator::new(len), &mut writer).map_err(|e| e.to_string())?;
    writer
        .finish()
        .and_then(|mut w| w.flush())
        .map_err(|e| e.to_string())?;
    let seal_time = start.elapsed();
    let sealed_len = fs::metadata(&sealed).map_err(|e| e.to_string())?.len();
    println!(
        "sealed   {len} bytes -> {sealed_len} bytes in {:.1} s ({})",
        seal_time.as_secs_f64(),
        rate(len, seal_time)
    );

    // Open: file -> verified output file.
    let start = Instant::now();
    let input = BufReader::new(File::open(&sealed).map_err(|e| e.to_string())?);
    let outcome = open_to_path(
        &key,
        context,
        &OpenPolicy::default(),
        input,
        &restored,
        Overwrite::Never,
    )
    .map_err(|e| e.to_string())?;
    let open_time = start.elapsed();
    if let Some(hidden) = &outcome.publication.leftover {
        eprintln!(
            "warning: the restored file may also still exist as {}",
            hidden.display()
        );
    }
    let n = outcome.bytes_written;
    println!(
        "opened   {n} bytes in {:.1} s ({}), verified before publication",
        open_time.as_secs_f64(),
        rate(n, open_time)
    );

    // Compare with the generator, a buffer at a time.
    let mut expected = Generator::new(len);
    let mut got = BufReader::new(File::open(&restored).map_err(|e| e.to_string())?);
    let (mut a, mut b) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    let mut same = n == len;
    let mut left = len;
    while same && left > 0 {
        let k = usize::try_from(left.min(1 << 16)).unwrap_or(1 << 16);
        expected
            .read_exact(&mut a[..k])
            .map_err(|e| e.to_string())?;
        got.read_exact(&mut b[..k]).map_err(|e| e.to_string())?;
        same = a[..k] == b[..k];
        left -= k as u64;
    }
    let peak_kib = peak.finish();
    println!();
    check("the restored file is byte-for-byte the original", same)?;

    // A truncated archive leaves nothing at the destination.
    fs::remove_file(&restored).map_err(|e| e.to_string())?;
    let truncated = File::open(&sealed)
        .map_err(|e| e.to_string())?
        .take(sealed_len - 1);
    let err = open_to_path(
        &key,
        context,
        &OpenPolicy::default(),
        BufReader::new(truncated),
        &restored,
        Overwrite::Never,
    );
    check(
        "a truncated archive fails (Error::Crypto) and leaves no file",
        err.as_ref().err().and_then(afterq_error) == Some(Error::Crypto) && !restored.exists(),
    )?;

    let growth_mib = peak_kib.saturating_sub(baseline) / 1024;
    let mib = |kib: u64| kib as f64 / 1024.0;
    println!(
        "\npeak resident memory {:.1} MiB (at start {:.1} MiB) for a {} MiB stream",
        mib(peak_kib),
        mib(baseline),
        len >> 20
    );
    check(
        &format!("memory stays flat: growth under {RSS_BUDGET_MIB} MiB"),
        peak_kib > 0 && growth_mib < RSS_BUDGET_MIB,
    )
}
