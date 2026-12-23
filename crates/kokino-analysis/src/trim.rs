//! The TRIM check: how much of a volume's free space still holds data.
//!
//! When a file is deleted on an SSD, the operating system tells the drive
//! (TRIM), and the drive then usually returns zeros for those blocks. Free
//! space that reads as zeros can also be space nothing was ever written to,
//! so free space alone does not settle it. The first blocks of deleted files
//! do: something was written there once. Both are sampled, evenly and at the
//! same places on every run, and the result says what to expect of carving.

use crate::fs::Fs;
use crate::FileRow;
use kokino_image::{BlockCache, Evidence, Volume};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};

const BLOCK: u64 = 4096;
/// Places read in the free space: enough for about 3 percentage points.
const SAMPLES: u64 = 1024;
/// Deleted files whose first block is read.
const MAX_DELETED: usize = 512;
/// Fewer deleted files than this say nothing.
const MIN_DELETED: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Free space and the content of deleted files are cleared.
    Cleared,
    /// Free space is empty, but deleted files keep their content.
    Unused,
    /// Free space is empty, and too few deleted files are left to say why.
    Empty,
    /// Part of the free space, or of the deleted files, is cleared.
    Partly,
    /// Free space holds data.
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrimCheck {
    pub verdict: Verdict,
    pub free_bytes: u64,
    /// Places in the free space that were read, and how many held one
    /// repeated 0x00 or 0xFF.
    pub sampled: u64,
    pub cleared: u64,
    /// Deleted files whose first block is still free, and how many of those
    /// blocks were cleared.
    pub deleted: u64,
    pub deleted_cleared: u64,
    pub summary: String,
}

/// One repeated 0x00 or 0xFF, what a drive returns for a trimmed block.
fn is_cleared(b: &[u8]) -> bool {
    matches!(b.first(), Some(&x) if (x == 0 || x == 0xFF) && b.iter().all(|&y| y == x))
}

fn block_at<R: Read + Seek>(r: &mut R, at: u64, len: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; len];
    r.seek(SeekFrom::Start(at)).ok()?;
    r.read_exact(&mut b).ok()?;
    Some(b)
}

/// Evenly spread places in the free runs: (offset, length).
fn places(runs: &[(u64, u64)], total: u64) -> Vec<(u64, usize)> {
    let n = total.div_ceil(BLOCK).min(SAMPLES);
    let (mut out, mut i, mut before) = (vec![], 0, 0u64);
    for k in 0..n {
        let want = (total as u128 * (2 * k + 1) as u128 / (2 * n) as u128) as u64;
        while i < runs.len() && before + runs[i].1 <= want {
            before += runs[i].1;
            i += 1;
        }
        let Some(&(start, len)) = runs.get(i) else { break };
        let in_run = (want - before) / BLOCK * BLOCK;
        out.push((start + in_run, BLOCK.min(len - in_run) as usize));
    }
    out.dedup();
    out
}

/// `None` for volumes without free space to check (shadow copies, discs,
/// collections, APFS).
pub fn check<R: Read + Seek>(ev: &Evidence, v: &Volume, fs: &Fs, r: &mut R, files: &[FileRow], trim_off: Option<bool>) -> Option<TrimCheck> {
    if v.shadow.is_some() {
        return None;
    }
    let mut runs: Vec<(u64, u64)> = fs.free_runs(r).ok()?.into_iter().filter(|x| x.1 > 0).collect();
    runs.sort_unstable();
    let total = runs.iter().fold(0u64, |a, x| a.saturating_add(x.1));
    if total == 0 {
        return None;
    }
    // A trimmed block of an encrypted volume is zeros in the image and turns
    // into noise when decrypted, so there the image itself is looked at too.
    let mut raw = if v.bitlocker.is_some() { BlockCache::new(ev.reader().ok()?).ok() } else { None };
    let mut cleared_at = |at: u64, len: usize| -> Option<bool> {
        if is_cleared(&block_at(r, at, len)?) {
            return Some(true);
        }
        Some(raw.as_mut().and_then(|x| block_at(x, v.start.checked_add(at)?, len)).is_some_and(|b| is_cleared(&b)))
    };

    let (mut sampled, mut cleared) = (0u64, 0u64);
    for (at, len) in places(&runs, total) {
        if let Some(c) = cleared_at(at, len) {
            sampled += 1;
            cleared += c as u64;
        }
    }
    if sampled == 0 {
        return None;
    }

    let mut firsts: Vec<(u64, usize)> = files
        .iter()
        .filter(|f| f.e.deleted && !f.e.is_dir && f.e.size >= 512)
        .filter_map(|f| {
            let at = f.e.data_offset()?;
            let i = runs.partition_point(|x| x.0 <= at).checked_sub(1)?;
            let left = (runs[i].0 + runs[i].1).checked_sub(at)?;
            let len = left.min(f.e.size).min(BLOCK);
            (len >= 512).then_some((at, len as usize))
        })
        .collect();
    firsts.sort_unstable();
    firsts.dedup_by_key(|x| x.0);
    let step = firsts.len().div_ceil(MAX_DELETED).max(1);
    let (mut deleted, mut deleted_cleared) = (0u64, 0u64);
    for &(at, len) in firsts.iter().step_by(step) {
        if let Some(c) = cleared_at(at, len) {
            deleted += 1;
            deleted_cleared += c as u64;
        }
    }

    let verdict = judge(sampled, cleared, deleted, deleted_cleared);
    let mut t = TrimCheck { verdict, free_bytes: total, sampled, cleared, deleted, deleted_cleared, summary: String::new() };
    t.summary = summary(&t, trim_off, ev.vdisk_info().is_some());
    Some(t)
}

fn judge(sampled: u64, cleared: u64, deleted: u64, deleted_cleared: u64) -> Verdict {
    let free = cleared as f64 / sampled.max(1) as f64;
    let files = (deleted >= MIN_DELETED).then(|| deleted_cleared as f64 / deleted as f64);
    match files {
        Some(d) if d >= 0.8 && free >= 0.5 => Verdict::Cleared,
        Some(d) if d <= 0.2 && free >= 0.9 => Verdict::Unused,
        Some(d) if d > 0.2 => Verdict::Partly,
        None if free >= 0.9 => Verdict::Empty,
        _ if free <= 0.5 => Verdict::Data,
        _ => Verdict::Partly,
    }
}

fn size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1u64 << 20) as f64),
        n => format!("{:.0} KB", n as f64 / 1024.0),
    }
}

/// Never "0%" or "100%" unless it was exactly none or all.
fn percent(part: u64, of: u64) -> String {
    match (part, of) {
        (0, _) => "none".into(),
        (p, o) if p == o => "all".into(),
        (p, o) => format!("about {:.0}%", (p as f64 * 100.0 / o as f64).clamp(1.0, 99.0)),
    }
}

fn summary(t: &TrimCheck, trim_off: Option<bool>, virtual_disk: bool) -> String {
    let mut s = format!("TRIM check: {} of {} places sampled in the free space ({}) read as empty", percent(t.cleared, t.sampled), t.sampled, size(t.free_bytes));
    s += ". ";
    if t.deleted > 0 {
        s += &format!("Of {} deleted file(s) whose space is still free, {} start with empty blocks. ", t.deleted, t.deleted_cleared);
    }
    s += match t.verdict {
        Verdict::Cleared => "Deleted content was cleared: most likely by an SSD (TRIM), or by wiping the free space. Carving will find little here; look for shadow copies, backups and copies inside other files.",
        Verdict::Unused => "Deleted files keep their content, so this free space was most likely never written to, not cleared by TRIM. Deleted files can be recovered.",
        Verdict::Empty => "The free space was never written to, cleared by an SSD (TRIM) or wiped; too few deleted files are left to tell which. Carving will find little here.",
        Verdict::Partly => "Part of the deleted content was cleared, by an SSD (TRIM) or by wiping. Carving can still find files in the rest.",
        Verdict::Data => "Most of the free space still holds data: carving is worthwhile.",
    };
    if matches!(t.verdict, Verdict::Cleared | Verdict::Empty | Verdict::Partly) {
        match trim_off {
            Some(true) => s += " TRIM was turned off in the Windows installation on this volume (DisableDeleteNotification is 1), which points away from TRIM.",
            Some(false) => s += " TRIM was on in the Windows installation on this volume.",
            None => {}
        }
        if virtual_disk {
            s += " On a virtual disk, blocks that were never written or were given back to the host also read as zeros.";
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert_eq!(judge(1000, 980, 200, 195), Verdict::Cleared);
        assert_eq!(judge(1000, 990, 200, 3), Verdict::Unused);
        assert_eq!(judge(1000, 990, 2, 2), Verdict::Empty);
        assert_eq!(judge(1000, 700, 0, 0), Verdict::Partly);
        assert_eq!(judge(1000, 700, 100, 50), Verdict::Partly);
        assert_eq!(judge(1000, 100, 100, 90), Verdict::Partly);
        assert_eq!(judge(1000, 100, 100, 2), Verdict::Data);
        assert_eq!(judge(1000, 0, 0, 0), Verdict::Data);
        assert_eq!((percent(0, 9), percent(9, 9), percent(1, 1000), percent(999, 1000)), ("none".into(), "all".into(), "about 1%".into(), "about 99%".into()));
    }

    #[test]
    fn places_stay_in_the_free_runs() {
        let runs = [(8192u64, 512u64), (20_480, 4096 * 3), (1 << 20, 1 << 30)];
        let total = runs.iter().map(|r| r.1).sum();
        let p = places(&runs, total);
        assert!(p.len() > 1000 && p.len() <= SAMPLES as usize);
        assert!(p.iter().all(|&(at, n)| n > 0 && runs.iter().any(|r| at >= r.0 && at + n as u64 <= r.0 + r.1)));
        assert_eq!(places(&[(4096, 512)], 512), [(4096, 512)]);
    }

    /// Deleted files in the free space of a real FAT16 volume: with their
    /// content, and cleared as an SSD does after TRIM.
    #[test]
    fn tells_a_trimmed_volume_from_an_unused_one() {
        let src = crate::fixture_path().with_file_name("fat16.img");
        if !src.exists() {
            return;
        }
        let ev = Evidence::open(&src).unwrap();
        let v = kokino_image::detect_volumes(&mut ev.reader().unwrap(), ev.size).into_iter().find(|v| crate::fs::supported(v.fs)).unwrap();
        let mut r = crate::volume_reader(&ev, &v).unwrap();
        let fs = Fs::open(&mut r, &v).unwrap();
        let (start, len) = fs.free_runs(&mut r).unwrap().into_iter().max_by_key(|x| x.1).unwrap();
        let mut disk = vec![];
        r.seek(SeekFrom::Start(0)).unwrap();
        r.read_to_end(&mut disk).unwrap();
        let files: Vec<FileRow> = (0..8u64)
            .map(|i| {
                let mut f = crate::antiforensics::tests::row(100 + i, "/gone.bin", false, 0, Some(""));
                (f.e.deleted, f.e.size) = (true, 4096);
                f.e.streams[0].first_offset = Some(start + i * 8192);
                f
            })
            .collect();
        for at in (start..start + len).step_by(4096) {
            disk[at as usize..(at + 4096).min(start + len) as usize].fill(0);
        }
        let run = |disk: &[u8], off| check(&ev, &v, &fs, &mut std::io::Cursor::new(disk), &files, off).unwrap();
        let t = run(&disk, Some(false));
        assert_eq!((t.verdict, t.deleted, t.deleted_cleared), (Verdict::Cleared, 8, 8), "{t:?}");
        assert!(t.summary.contains("TRIM was on in"), "{}", t.summary);
        assert!(run(&disk, Some(true)).summary.contains("points away from TRIM"));

        for i in 0..8 {
            disk[(start + i * 8192) as usize..][..4096].fill(0x5A);
        }
        let t = run(&disk, Some(true));
        assert_eq!((t.verdict, t.deleted, t.deleted_cleared), (Verdict::Unused, 8, 0), "{t:?}");
        assert!(!t.summary.contains("DisableDelete"), "{}", t.summary);

        for at in start..start + len {
            disk[at as usize] = (at % 251) as u8;
        }
        assert_eq!(run(&disk, None).verdict, Verdict::Data);

        // An encrypted volume: zeros in the image, noise once decrypted.
        let mut u = v.clone();
        u.bitlocker = Some(kokino_image::BitLockerRef { of_volume: v.index, method: String::new(), protector: String::new() });
        let t = check(&ev, &u, &fs, &mut std::io::Cursor::new(&disk), &files, None).unwrap();
        // One of the places holds a real file's remains in this image.
        assert_eq!((t.verdict, t.deleted_cleared), (Verdict::Cleared, 7), "{t:?}");
    }
}
