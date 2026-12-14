// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing a raw UDIF image (Y3 F2).
//!
//! An image whose chunks are all stored raw is a plain disk laid out in
//! pieces: each chunk says where its sectors live in the data fork.
//! [`UdifTarget`] maps disk offsets to those places and writes there. It
//! never writes the property list or the `koly` trailer, so everything that
//! describes the image stays as the creating tool wrote it.
//!
//! An image is refused (the open fails with `ReadOnly`, nothing is written)
//! unless all of these hold, because a write would otherwise land nowhere,
//! in two places, or in bytes that are not disk data:
//!
//! - every chunk is raw: zero-fill, ignore and compressed chunks have no
//!   storage (or storage a write would have to re-encode);
//! - the chunks cover the whole disk without gaps;
//! - no two chunks share a byte of the file, and none touches the property
//!   list or the trailer;
//! - no checksum is set in the trailer or in a `mish` block (a write would
//!   make it wrong, and macOS verifies checksums when it attaches an image);
//! - the data fork starts at byte 0 and no `mish` block has a data offset of
//!   its own (the sum of those offsets is unsettled for real images, see
//!   `chunk_file_offset`, and a wrong guess writes to the wrong bytes).

use std::sync::Arc;

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

use super::{Codec, SECTOR, UdifSource, WriteFacts};

/// One run of disk bytes and where the data fork keeps it.
#[derive(Debug, Clone, Copy)]
struct Extent {
    /// First disk byte.
    start: u64,
    /// One past the last disk byte.
    end: u64,
    /// File offset of `start`.
    offset: u64,
}

/// The disk inside a raw UDIF image, readable and writable. Offsets start at
/// 0 at the first byte of the disk.
pub struct UdifTarget {
    file: Arc<dyn BlockTarget>,
    len: u64,
    /// Sorted by `start`, contiguous from 0 to `len`, file ranges disjoint.
    extents: Vec<Extent>,
}

impl std::fmt::Debug for UdifTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdifTarget")
            .field("len", &self.len)
            .field("extents", &self.extents.len())
            .finish_non_exhaustive()
    }
}

fn refuse(reason: &'static str) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

fn inconsistent(at: u64) -> Error {
    Error::Corrupt(Corruption::new(
        "UDIF chunk",
        Location::Byte(at),
        CorruptKind::Other("chunk table is inconsistent"),
    ))
}

impl UdifTarget {
    /// Reads the image in `file` and returns its disk as a target.
    ///
    /// Fails with [`Error::ReadOnly`] (and a reason) for an image that does
    /// not meet the conditions in the module docs, with the errors of
    /// [`UdifSource::new`] for a damaged or unsupported one.
    pub fn new(file: Arc<dyn BlockTarget>) -> Result<Self> {
        let as_source: Arc<dyn BlockSource> = file.clone();
        let (len, extents) = layout(as_source)?;
        Ok(Self { file, len, extents })
    }

    /// Reads `file` (an image opened read-only) and says whether
    /// [`UdifTarget::new`] would accept it, with the same refusals. Opens
    /// nothing for writing, so an app can ask before it takes a write handle.
    pub fn check(file: Arc<dyn BlockSource>) -> Result<()> {
        layout(file).map(|_| ())
    }

    /// Calls `piece(file offset, start in the caller's buffer, bytes)` for
    /// each run of `len` disk bytes at `offset` that lies in one extent.
    fn pieces(
        &self,
        offset: u64,
        len: usize,
        mut piece: impl FnMut(u64, usize, usize) -> Result<()>,
    ) -> Result<()> {
        check_range(offset, len, self.len)?;
        let mut pos = offset;
        let mut done = 0usize;
        let mut index = self.extents.partition_point(|e| e.end <= pos);
        // Bounded: every pass consumes at least one byte or fails.
        while done < len {
            let e = self
                .extents
                .get(index)
                .filter(|e| e.start <= pos && pos < e.end)
                .ok_or_else(|| inconsistent(pos))?;
            let avail = usize::try_from(e.end.saturating_sub(pos)).unwrap_or(usize::MAX);
            let n = avail.min(len.saturating_sub(done));
            let at = e
                .offset
                .checked_add(pos.saturating_sub(e.start))
                .ok_or_else(|| inconsistent(pos))?;
            piece(at, done, n)?;
            done = done.saturating_add(n);
            pos = pos.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            index = index.saturating_add(1);
        }
        Ok(())
    }
}

/// The disk length and extents of the image in `file`.
fn layout(file: Arc<dyn BlockSource>) -> Result<(u64, Vec<Extent>)> {
    let source = UdifSource::new(file)?;
    let extents = raw_extents(&source, &source.fork)?;
    Ok((source.len, extents))
}

/// The disk-to-file map of `source`, or the reason it cannot be written.
fn raw_extents(source: &UdifSource, facts: &WriteFacts) -> Result<Vec<Extent>> {
    if facts.checksummed {
        return Err(refuse(
            "this disk image carries checksums that writing would make wrong",
        ));
    }
    if facts.data_offset != 0 || facts.mish_data_offset {
        return Err(refuse(
            "this disk image has a data offset that Disk Atlas does not write through",
        ));
    }
    if source.len == 0 || source.chunks.is_empty() {
        return Err(refuse("this disk image has no disk data to write"));
    }
    let mut extents = Vec::with_capacity(source.chunks.len());
    let mut next = 0u64;
    for c in &source.chunks {
        if c.codec != Codec::Raw {
            return Err(refuse(
                "this disk image is compressed or has empty areas, so it is read-only",
            ));
        }
        if c.start != next || c.end <= c.start || c.start % SECTOR != 0 || c.end % SECTOR != 0 {
            return Err(refuse("this disk image does not cover its whole disk"));
        }
        next = c.end;
        let size = c.end.saturating_sub(c.start);
        let file_end = c
            .offset
            .checked_add(size)
            .ok_or_else(|| inconsistent(c.offset))?;
        if file_end > facts.data_end || c.length < size {
            return Err(inconsistent(c.offset));
        }
        extents.push(Extent {
            start: c.start,
            end: c.end,
            offset: c.offset,
        });
    }
    if next != source.len {
        return Err(refuse("this disk image does not cover its whole disk"));
    }
    // No two chunks may share a file byte, and none may touch the property
    // list or the trailer.
    let mut by_file: Vec<(u64, u64)> = extents
        .iter()
        .map(|e| {
            (
                e.offset,
                e.offset.saturating_add(e.end.saturating_sub(e.start)),
            )
        })
        .collect();
    by_file.sort_unstable();
    let mut prev_end = 0u64;
    for &(start, end) in &by_file {
        if start < prev_end {
            return Err(refuse("this disk image stores two areas in the same bytes"));
        }
        prev_end = end;
        let (xml_start, xml_end) = facts.xml;
        let hits_xml = start < xml_end && xml_start < end;
        if hits_xml || end > facts.trailer_at {
            return Err(refuse(
                "this disk image stores disk data over its own description",
            ));
        }
    }
    Ok(extents)
}

impl BlockSource for UdifTarget {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let len = buf.len();
        self.pieces(offset, len, |at, from, n| {
            let end = from.checked_add(n).ok_or_else(|| inconsistent(at))?;
            let part = buf.get_mut(from..end).ok_or_else(|| inconsistent(at))?;
            self.file.read_at(at, part)
        })
    }
}

impl BlockTarget for UdifTarget {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.pieces(offset, buf.len(), |at, from, n| {
            let end = from.checked_add(n).ok_or_else(|| inconsistent(at))?;
            let part = buf.get(from..end).ok_or_else(|| inconsistent(at))?;
            self.file.write_at(at, part)
        })
    }

    fn flush(&self) -> Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use atlas_fs_core::io::block::MemTarget;

    use super::*;
    use crate::udif::tests::{Block, Built, ChunkSpec, assemble, build, mish, pattern, plist_xml};

    const RAW: u32 = 1;

    fn open(bytes: Vec<u8>) -> Result<UdifTarget> {
        UdifTarget::new(Arc::new(MemTarget::new(bytes)))
    }

    fn raw_image() -> Built {
        // Two raw chunks in one block: sectors 0..4 and 4..12.
        build(
            &[Block {
                first: 0,
                chunks: vec![
                    ChunkSpec::raw(0, pattern(4 * 512, 1)),
                    ChunkSpec::raw(4, pattern(8 * 512, 2)),
                ],
            }],
            12,
        )
    }

    #[test]
    fn a_raw_image_reads_and_writes_across_chunks_and_nothing_else() {
        let built = raw_image();
        let mem = Arc::new(MemTarget::new(built.bytes.clone()));
        let t = UdifTarget::new(mem.clone()).unwrap();
        assert_eq!(t.len(), 12 * 512);
        let mut all = vec![0u8; 12 * 512];
        t.read_at(0, &mut all).unwrap();
        assert_eq!(all, built.disk);
        // A write that crosses the chunk boundary at sector 4.
        t.write_at(4 * 512 - 3, b"abcdef").unwrap();
        t.flush().unwrap();
        let mut got = [0u8; 6];
        t.read_at(4 * 512 - 3, &mut got).unwrap();
        assert_eq!(&got, b"abcdef");
        // Past the disk: refused, nothing written.
        assert!(t.write_at(12 * 512 - 1, b"xy").is_err());
        assert!(t.write_at(u64::MAX, b"x").is_err());
        let mut after = vec![0u8; built.bytes.len()];
        mem.read_at(0, &mut after).unwrap();
        let mut want = built.bytes.clone();
        want[4 * 512 - 3..4 * 512 + 3].copy_from_slice(b"abcdef");
        // Only the six bytes changed: the plist and the trailer are the
        // creating tool's bytes.
        assert_eq!(after, want);
    }

    #[test]
    fn chunks_stored_out_of_order_in_the_file_still_map_correctly() {
        // Disk sectors 0..2 live after sectors 2..4 in the data fork.
        let a = pattern(2 * 512, 7);
        let b = pattern(2 * 512, 9);
        let mut fork = b.clone();
        fork.extend_from_slice(&a);
        let m = mish(0, &[(RAW, 0, 2, 1024, 1024), (RAW, 2, 2, 0, 1024)]);
        let image = assemble(&fork, plist_xml(&[m]).as_bytes(), 4);
        let t = open(image).unwrap();
        let mut got = vec![0u8; 2048];
        t.read_at(0, &mut got).unwrap();
        assert_eq!(&got[..1024], &a[..]);
        assert_eq!(&got[1024..], &b[..]);
    }

    #[test]
    fn compressed_empty_gapped_and_checksummed_images_are_read_only() {
        let refused = |bytes: Vec<u8>| matches!(open(bytes), Err(Error::ReadOnly { .. }));
        // Compressed chunk.
        let z = build(
            &[Block {
                first: 0,
                chunks: vec![ChunkSpec::zlib(0, pattern(4 * 512, 3))],
            }],
            4,
        );
        assert!(refused(z.bytes));
        // Zero-fill chunk.
        let zero = build(
            &[Block {
                first: 0,
                chunks: vec![
                    ChunkSpec::raw(0, pattern(2 * 512, 3)),
                    ChunkSpec::empty(0, 2, 2),
                ],
            }],
            4,
        );
        assert!(refused(zero.bytes));
        // A gap: the disk is 6 sectors, the chunks cover 4.
        let gap = build(
            &[Block {
                first: 0,
                chunks: vec![ChunkSpec::raw(0, pattern(4 * 512, 3))],
            }],
            6,
        );
        assert!(refused(gap.bytes));
        // Checksums in the trailer (data fork type 2, master type 2).
        let good = raw_image();
        for at in [80usize, 352] {
            let mut bytes = good.bytes.clone();
            let koly = bytes.len() - 512;
            bytes[koly + at..koly + at + 4].copy_from_slice(&2u32.to_be_bytes());
            assert!(refused(bytes), "trailer checksum at {at}");
        }
        // A checksum in the mish block, and a mish data offset.
        let mut m = good.mishes[0].clone();
        m[64..68].copy_from_slice(&2u32.to_be_bytes());
        assert!(refused(good.with_mishes(&[m])), "mish checksum");
        let mut m = good.mishes[0].clone();
        m[24..32].copy_from_slice(&512u64.to_be_bytes());
        assert!(open(good.with_mishes(&[m])).is_err(), "mish data offset");
        // The data fork not at 0.
        let mut bytes = good.bytes.clone();
        let koly = bytes.len() - 512;
        bytes[koly + 24..koly + 32].copy_from_slice(&512u64.to_be_bytes());
        assert!(open(bytes).is_err());
    }

    #[test]
    fn overlapping_file_ranges_and_chunks_over_the_plist_are_refused() {
        let data = pattern(2 * 512, 5);
        // Both chunks name the same file bytes.
        let m = mish(0, &[(RAW, 0, 2, 0, 1024), (RAW, 2, 2, 0, 1024)]);
        let image = assemble(&data, plist_xml(&[m]).as_bytes(), 4);
        assert!(matches!(open(image), Err(Error::ReadOnly { .. })));
        // The data fork is declared to cover the property list, and the
        // second chunk lies in it.
        let m = mish(0, &[(RAW, 0, 2, 0, 1024), (RAW, 2, 2, 1024, 1024)]);
        let xml = plist_xml(&[m]);
        let mut fork = data.clone();
        fork.extend_from_slice(xml.as_bytes());
        let mut image = assemble(&fork, xml.as_bytes(), 4);
        let koly = image.len() - 512;
        // assemble() puts the plist after the fork; point the trailer at the
        // copy inside the fork (offset 1024) instead.
        image[koly + 216..koly + 224].copy_from_slice(&1024u64.to_be_bytes());
        assert!(matches!(open(image), Err(Error::ReadOnly { .. })));
    }

    #[test]
    fn garbage_never_panics() {
        for len in [0usize, 1, 100, 511, 512, 513, 4096] {
            assert!(open(vec![0xA5; len]).is_err());
            assert!(open(vec![0; len]).is_err());
        }
    }
}
