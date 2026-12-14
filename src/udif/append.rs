// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing a UDIF image whose chunks are compressed, or that carries
//! checksums (Y4 F6).
//!
//! [`UdifWriter`] never changes a byte of the committed image in place. A
//! write goes to a decoded copy of the part of the disk it touches (a *unit*:
//! one compressed chunk, or at most 1 MiB of a raw or empty one) held in
//! memory. [`flush`](BlockTarget::flush) *commits* every changed unit:
//!
//! 1. each unit is stored again, as at most 1 MiB pieces, in the method its
//!    chunk had (zlib, bzip2, LZFSE or xz; an ADC chunk comes back as zlib,
//!    and a raw or empty one in the image's most used method; a piece that is
//!    all zeros becomes an empty chunk and one that does not shrink stays
//!    raw), on as many threads as the machine has;
//! 2. the file grows to its new length and an exact copy of the committed
//!    trailer is written at its end, so that the file ends in a valid trailer
//!    at every moment after that, and describes the image as it was;
//! 3. the new chunk data and the new property list are written after the
//!    old trailer, and flushed;
//! 4. the new trailer replaces the copy, in one 512-byte write that does not
//!    cross a sector.
//!
//! So a cut before step 4 leaves the old image, whole, and after it the new
//! one. Between the file growing and the copy being written the file ends in
//! zeros: [`UdifSource`] and [`UdifWriter::new`] then look back for the last
//! intact trailer, which is the old image, and the writer cuts the file back
//! to it. The old chunks, the old property list and the old trailer stay in
//! the data fork as dead bytes; nothing is reclaimed.
//!
//! Checksums that the image records (type 2, CRC-32) are kept right without
//! reading the image: a `mish` block's from the change in each unit
//! ([`crc::changed`]), the data fork's by extending it over the new bytes,
//! the master one from the `mish` ones. Types other than none and CRC-32 are
//! refused (MD5 would need the whole image again). A code signature in the
//! trailer is dropped.
//!
//! Refused with [`Error::ReadOnly`] and a reason: a data fork that does not
//! start at 0, a `mish` data offset, checksum types other than none and
//! CRC-32, chunks that are out of order or leave a gap in the disk, a
//! property list this code cannot find the `blkx` data of.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};
use base64::Engine as _;

use super::{
    CHUNK_ENTRY, Codec, MAX_CHUNKS, MISH, MISH_HEADER, SECTOR, TRAILER_BYTES, TRAILER_LEN,
    UdifSource, be_u32, be_u64, kind, len64,
};
use crate::{crc, plist};

/// The size of a unit of an empty or raw chunk, and of a piece stored.
const UNIT: u64 = 1 << 20;
/// Decoded bytes held before a commit is forced.
const DIRTY_MAX: u64 = 128 << 20;
/// Decoded bytes of committed units kept for reading.
const CLEAN_MAX: u64 = 32 << 20;
/// The most threads that store pieces.
const MAX_THREADS: usize = 8;
/// Sectors a chunk may need a buffer for, as `hdiutil` writes the `mish` field
/// (2048 sectors of 1 MiB and 8 of slack).
const BUFFER_SECTORS: u32 = 2056;

fn refuse(reason: &'static str) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

fn inconsistent(what: &'static str) -> Error {
    Error::Corrupt(Corruption::new(
        "UDIF writer",
        Location::Byte(0),
        CorruptKind::Other(what),
    ))
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| inconsistent("a length overflows"))
}

fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| inconsistent("a length overflows"))
}

fn sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b)
        .ok_or_else(|| inconsistent("a length underflows"))
}

fn usz(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| inconsistent("a length does not fit in memory"))
}

fn put_u32(b: &mut [u8], at: usize, v: u32) -> Result<()> {
    b.get_mut(at..at.saturating_add(4))
        .ok_or_else(|| inconsistent("a header is too short"))?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

fn put_u64(b: &mut [u8], at: usize, v: u64) -> Result<()> {
    b.get_mut(at..at.saturating_add(8))
        .ok_or_else(|| inconsistent("a header is too short"))?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

/// How a piece is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Raw,
    Zlib,
    Bzip2,
    Lzfse,
    Lzma,
}

impl Method {
    fn of(codec: Codec) -> Self {
        match codec {
            Codec::Bzip2 => Self::Bzip2,
            Codec::Lzfse => Self::Lzfse,
            Codec::Lzma => Self::Lzma,
            Codec::Zlib | Codec::Adc => Self::Zlib,
            Codec::Raw | Codec::Zero => Self::Raw,
        }
    }

    fn kind(self) -> u32 {
        match self {
            Self::Raw => kind::RAW,
            Self::Zlib => kind::ZLIB,
            Self::Bzip2 => kind::BZIP2,
            Self::Lzfse => kind::LZFSE,
            Self::Lzma => kind::LZMA,
        }
    }

    /// The name shown to a user.
    fn name(self) -> &'static str {
        match self {
            Self::Raw => "uncompressed",
            Self::Zlib => "zlib",
            Self::Bzip2 => "bzip2",
            Self::Lzfse => "LZFSE",
            Self::Lzma => "LZMA",
        }
    }
}

/// Stores `data`: its chunk type and bytes. All zeros is an empty chunk, and
/// data that does not shrink stays raw.
fn store(method: Method, data: &[u8]) -> (u32, Vec<u8>) {
    if data.iter().all(|&b| b == 0) {
        return (kind::ZERO, Vec::new());
    }
    let coded = match method {
        Method::Raw => None,
        Method::Zlib => Some(miniz_oxide::deflate::compress_to_vec_zlib(data, 6)),
        Method::Bzip2 => {
            use std::io::Write as _;
            let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
            e.write_all(data).ok().and_then(|()| e.finish().ok())
        }
        Method::Lzfse => {
            let mut out = Vec::new();
            lzfse_rust::encode_bytes(data, &mut out).ok().map(|_| out)
        }
        Method::Lzma => {
            use std::io::Write as _;
            let dict = u32::try_from(data.len())
                .unwrap_or(1 << 20)
                .clamp(4096, 1 << 20);
            let mut options = lzma_rust2::XzOptions::with_preset(6);
            options.lzma_options.dict_size = dict;
            lzma_rust2::XzWriter::new(Vec::new(), options)
                .ok()
                .and_then(|mut w| w.write_all(data).ok().and_then(|()| w.finish().ok()))
        }
    };
    match coded {
        Some(c) if c.len() < data.len() => (method.kind(), c),
        _ => (kind::RAW, data.to_vec()),
    }
}

/// One entry of a `mish` block.
#[derive(Debug, Clone, Copy)]
struct Entry {
    kind: u32,
    comment: u32,
    /// First sector, counted from the start of its block.
    sector: u64,
    sectors: u64,
    offset: u64,
    length: u64,
}

impl Entry {
    fn parse(b: &[u8]) -> Option<Self> {
        Some(Self {
            kind: be_u32(b, 0)?,
            comment: be_u32(b, 4)?,
            sector: be_u64(b, 8)?,
            sectors: be_u64(b, 16)?,
            offset: be_u64(b, 24)?,
            length: be_u64(b, 32)?,
        })
    }

    fn push(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.comment.to_be_bytes());
        out.extend_from_slice(&self.sector.to_be_bytes());
        out.extend_from_slice(&self.sectors.to_be_bytes());
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// An entry that stands for sectors of the disk.
    fn covers(&self) -> bool {
        self.sectors > 0 && self.kind != kind::COMMENT && self.kind != kind::TERMINATOR
    }

    fn is_empty_kind(&self) -> bool {
        self.kind == kind::ZERO || self.kind == kind::IGNORE
    }
}

/// A `mish` block: the header as it was read, and its entries.
#[derive(Debug, Clone)]
struct Mish {
    header: Vec<u8>,
    /// First disk sector.
    first: u64,
    sectors: u64,
    /// The CRC-32 the block records, when it records one.
    crc: Option<u32>,
    entries: Vec<Entry>,
}

impl Mish {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MISH_HEADER || be_u32(bytes, 0) != Some(MISH) {
            return Err(refuse("this disk image's block table is not understood"));
        }
        if be_u64(bytes, 24) != Some(0) {
            return Err(refuse(
                "this disk image has a data offset that Disk Atlas does not write through",
            ));
        }
        let crc = match be_u32(bytes, 64) {
            Some(0) => None,
            Some(2) if be_u32(bytes, 68) == Some(32) => be_u32(bytes, 72),
            _ => {
                return Err(refuse(
                    "this disk image records a kind of checksum that Disk Atlas cannot keep right",
                ));
            }
        };
        let first = be_u64(bytes, 8).ok_or_else(|| inconsistent("short header"))?;
        let sectors = be_u64(bytes, 16).ok_or_else(|| inconsistent("short header"))?;
        let count = usz(u64::from(
            be_u32(bytes, 200).ok_or_else(|| inconsistent("short header"))?,
        ))?;
        let want = count
            .checked_mul(CHUNK_ENTRY)
            .and_then(|n| n.checked_add(MISH_HEADER))
            .ok_or_else(|| inconsistent("count"))?;
        if bytes.len() != want {
            return Err(refuse(
                "this disk image's block table has bytes after its chunks",
            ));
        }
        let mut entries = Vec::with_capacity(count);
        for raw in bytes
            .get(MISH_HEADER..)
            .unwrap_or_default()
            .as_chunks::<CHUNK_ENTRY>()
            .0
        {
            entries.push(Entry::parse(raw).ok_or_else(|| inconsistent("entry"))?);
        }
        let mish = Self {
            header: bytes.get(..MISH_HEADER).unwrap_or_default().to_vec(),
            first,
            sectors,
            crc,
            entries,
        };
        mish.check_tiling()?;
        Ok(mish)
    }

    /// The chunks must follow each other from the first sector to the last.
    fn check_tiling(&self) -> Result<()> {
        let mut next = 0u64;
        for e in self.entries.iter().filter(|e| e.covers()) {
            if e.sector != next {
                return Err(refuse(
                    "this disk image's chunks are out of order or leave gaps in the disk",
                ));
            }
            next = add(next, e.sectors)?;
        }
        if next != self.sectors {
            return Err(refuse(
                "this disk image's chunks do not cover all of their block",
            ));
        }
        Ok(())
    }

    /// How many bytes of this block's checksum come after disk byte `byte`:
    /// the decoded bytes of its chunks, "ignore" chunks left out.
    fn summed_after(&self, byte: u64) -> Result<u64> {
        let (start, end) = self.byte_range()?;
        if !self
            .entries
            .iter()
            .any(|e| e.covers() && e.kind == kind::IGNORE)
        {
            return sub(end, byte);
        }
        let mut total = 0u64;
        for e in self
            .entries
            .iter()
            .filter(|e| e.covers() && e.kind != kind::IGNORE)
        {
            let es = add(start, mul(e.sector, SECTOR)?)?;
            let ee = add(es, mul(e.sectors, SECTOR)?)?;
            total = add(total, ee.saturating_sub(es.max(byte)))?;
        }
        Ok(total)
    }

    /// First byte of the block on the disk, and one past its last.
    fn byte_range(&self) -> Result<(u64, u64)> {
        let start = mul(self.first, SECTOR)?;
        let end = mul(add(self.first, self.sectors)?, SECTOR)?;
        Ok((start, end))
    }

    fn to_bytes(&self, buffer_sectors: u32) -> Result<Vec<u8>> {
        let mut out = self.header.clone();
        put_u32(
            &mut out,
            200,
            u32::try_from(self.entries.len()).map_err(|_| inconsistent("count"))?,
        )?;
        if let Some(c) = self.crc {
            put_u32(&mut out, 72, c)?;
        }
        let old = be_u32(&out, 32).unwrap_or(0);
        if old != 0 {
            put_u32(&mut out, 32, old.max(buffer_sectors))?;
        }
        out.reserve(self.entries.len().saturating_mul(CHUNK_ENTRY));
        for e in &self.entries {
            e.push(&mut out);
        }
        Ok(out)
    }
}

/// The byte ranges of the `<data>` text of each entry of the `blkx` array of
/// a property list, in order; `None` when the text is not laid out as the
/// image writers lay it out.
fn blkx_spans(xml: &[u8]) -> Option<Vec<(usize, usize)>> {
    fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        let tail = hay.get(from..)?;
        tail.windows(needle.len())
            .position(|w| w == needle)
            .map(|p| p.saturating_add(from))
    }
    let key = find(xml, b"<key>blkx</key>", 0)?;
    let mut at = find(xml, b"<array>", key)?.checked_add(b"<array>".len())?;
    let mut depth = 0usize;
    let mut spans = Vec::new();
    // Bounded: every pass moves `at` forward by at least one byte or returns.
    loop {
        let next_data = find(xml, b"<key>Data</key>", at);
        let next_close = find(xml, b"</array>", at)?;
        let next_open = find(xml, b"<array>", at);
        let data = next_data.filter(|&d| d < next_close && next_open.is_none_or(|o| d < o));
        match (data, next_open) {
            (Some(d), _) if depth == 0 => {
                let open = find(xml, b"<data>", d)?;
                let start = open.checked_add(b"<data>".len())?;
                let end = find(xml, b"</data>", start)?;
                spans.push((start, end));
                at = end.checked_add(b"</data>".len())?;
            }
            (_, Some(o)) if o < next_close => {
                depth = depth.checked_add(1)?;
                at = o.checked_add(b"<array>".len())?;
            }
            _ => {
                if depth == 0 {
                    return Some(spans);
                }
                depth = depth.checked_sub(1)?;
                at = next_close.checked_add(b"</array>".len())?;
            }
        }
    }
}

/// The bytes the base64 text between `<data>` and `</data>` stands for.
fn decode_span(text: &[u8]) -> Option<Vec<u8>> {
    let compact: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
}

/// `bytes` as base64 laid out like the text it replaces (`old`): the same
/// leading and trailing white space, and lines as long as the old ones.
fn encode_like(old: &[u8], bytes: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let lead = old
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(old.len());
    let trail = old
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(old.len(), |p| p.saturating_add(1));
    let prefix = old.get(..lead).unwrap_or_default();
    let suffix = old.get(trail..).unwrap_or_default();
    let body = old.get(lead..trail).unwrap_or_default();
    let line = body
        .iter()
        .position(|&b| b == b'\n')
        .filter(|&p| p > 0)
        .unwrap_or(52)
        .clamp(16, 1024);
    // The white space that starts each line is what follows the last newline
    // of the leading white space.
    let indent: Vec<u8> = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|p| {
            prefix
                .get(p.saturating_add(1)..)
                .unwrap_or_default()
                .to_vec()
        })
        .unwrap_or_default();
    let mut out = prefix.to_vec();
    let multi = prefix.contains(&b'\n');
    for (i, piece) in b64.as_bytes().chunks(line).enumerate() {
        if i > 0 && multi {
            out.push(b'\n');
            out.extend_from_slice(&indent);
        }
        out.extend_from_slice(piece);
    }
    out.extend_from_slice(suffix);
    out
}

/// Decoded data of a part of the disk that has been written.
struct Unit {
    data: Vec<u8>,
    /// [`crc::raw`] of the bytes this unit held at the last commit.
    raw_before: u32,
    /// The codec of the chunk it was read from, if it was compressed.
    from: Option<Codec>,
    /// It was read from an "ignore" chunk.
    ignore: bool,
}

impl Unit {
    fn len(&self) -> u64 {
        len64(self.data.len())
    }
}

/// What a writer says about an image it would write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The method the image's chunks are stored in (or "uncompressed").
    pub method: &'static str,
    /// The image carries a code signature, which a save removes.
    pub signed: bool,
    /// The image records checksums, which a save keeps right.
    pub checksummed: bool,
    /// The file ended in something other than a trailer (a save was cut off).
    pub interrupted: bool,
}

struct Inner {
    base: UdifSource,
    mishes: Vec<Mish>,
    xml: Vec<u8>,
    spans: Vec<(usize, usize)>,
    koly: [u8; TRAILER_BYTES],
    /// Length of the data fork (it starts at 0).
    fork_end: u64,
    fork_crc: Option<u32>,
    master: bool,
    /// File length at the last commit: where the trailer ends.
    end: u64,
    method: Method,
    signed: bool,
    interrupted: bool,
    dirty: BTreeMap<u64, Unit>,
    dirty_bytes: u64,
    clean: BTreeMap<u64, Unit>,
    clean_bytes: u64,
    dirty_max: u64,
}

fn crc_of_mishes(mishes: &[Mish]) -> u32 {
    let mut bytes = Vec::with_capacity(mishes.len().saturating_mul(4));
    for m in mishes {
        bytes.extend_from_slice(&m.crc.unwrap_or(0).to_be_bytes());
    }
    crc::crc32(&bytes)
}

impl Inner {
    fn open(file: &Arc<dyn BlockSource>) -> Result<Self> {
        let base = UdifSource::new(Arc::clone(file))?;
        let facts = base.fork;
        if facts.data_offset != 0 || facts.mish_data_offset {
            return Err(refuse(
                "this disk image has a data offset that Disk Atlas does not write through",
            ));
        }
        let mut koly = [0u8; TRAILER_BYTES];
        file.read_at(facts.trailer_at, &mut koly)?;
        // Checksum kinds: none, or CRC-32 of 32 bits.
        let checksum = |at: usize| -> Result<Option<u32>> {
            match (be_u32(&koly, at), be_u32(&koly, at.saturating_add(4))) {
                (Some(0), _) => Ok(None),
                (Some(2), Some(32)) => Ok(Some(be_u32(&koly, at.saturating_add(8)).unwrap_or(0))),
                _ => Err(refuse(
                    "this disk image records a kind of checksum that Disk Atlas cannot keep right",
                )),
            }
        };
        let fork_crc = checksum(80)?;
        let master_crc = checksum(352)?;
        let signed = be_u64(&koly, 296).unwrap_or(0) != 0 || be_u64(&koly, 304).unwrap_or(0) != 0;

        let xml_len = usz(sub(facts.xml.1, facts.xml.0)?)?;
        let mut xml = vec![0u8; xml_len];
        file.read_at(facts.xml.0, &mut xml)?;
        let root = plist::parse(&xml)?;
        let blkx = root
            .get("resource-fork")
            .and_then(|f| f.get("blkx"))
            .and_then(plist::Value::as_array)
            .ok_or_else(|| inconsistent("the property list has no blkx array"))?;
        let mut mishes = Vec::with_capacity(blkx.len());
        for entry in blkx {
            let data = entry
                .get("Data")
                .and_then(plist::Value::as_data)
                .ok_or_else(|| inconsistent("a blkx entry has no data"))?;
            mishes.push(Mish::parse(data)?);
        }
        let spans = blkx_spans(&xml)
            .filter(|s| s.len() == mishes.len())
            .ok_or_else(|| {
                refuse("this disk image's property list is not laid out as Disk Atlas can edit it")
            })?;
        for (span, mish) in spans.iter().zip(&mishes) {
            let text = xml.get(span.0..span.1).unwrap_or_default();
            let want = mish.to_bytes(0)?;
            let got = decode_span(text);
            let same_but_header = got.as_deref().is_some_and(|g| g.len() == want.len());
            if !same_but_header {
                return Err(refuse(
                    "this disk image's property list is not laid out as Disk Atlas can edit it",
                ));
            }
        }

        // The mish blocks must tile the disk from sector 0.
        let mut next = 0u64;
        let mut order: Vec<&Mish> = mishes.iter().collect();
        order.sort_by_key(|m| m.first);
        for m in order {
            if m.first != next {
                return Err(refuse(
                    "this disk image's blocks leave gaps in the disk or overlap",
                ));
            }
            next = add(next, m.sectors)?;
        }
        if mul(next, SECTOR)? != base.len {
            return Err(refuse("this disk image does not cover its whole disk"));
        }
        let mut chunks = 0u64;
        for m in &mishes {
            chunks = add(chunks, len64(m.entries.len()))?;
        }
        if chunks > MAX_CHUNKS {
            return Err(refuse("this disk image has too many chunks"));
        }
        let master = master_crc.is_some();
        if let Some(stored) = master_crc {
            let all_checked = mishes.iter().all(|m| m.crc.is_some());
            if !all_checked || crc_of_mishes(&mishes) != stored {
                return Err(refuse(
                    "this disk image's master checksum is not one Disk Atlas can recompute",
                ));
            }
        }

        // The method of an image: what most of its disk is stored in.
        let mut weight = [0u64; 5];
        for c in &base.chunks {
            let slot = match Method::of(c.codec) {
                Method::Raw => continue,
                Method::Zlib => 1,
                Method::Bzip2 => 2,
                Method::Lzfse => 3,
                Method::Lzma => 4,
            };
            if let Some(w) = weight.get_mut(slot) {
                *w = w.saturating_add(c.end.saturating_sub(c.start));
            }
        }
        let best = weight
            .iter()
            .enumerate()
            .skip(1)
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(&a.0)))
            .filter(|&(_, &w)| w > 0)
            .map_or(0, |(i, _)| i);
        let method = [
            Method::Raw,
            Method::Zlib,
            Method::Bzip2,
            Method::Lzfse,
            Method::Lzma,
        ]
        .get(best)
        .copied()
        .unwrap_or(Method::Raw);

        let interrupted = file.len() != add(facts.trailer_at, TRAILER_LEN)?;
        Ok(Self {
            base,
            mishes,
            xml,
            spans,
            koly,
            fork_end: facts.data_end,
            fork_crc,
            master,
            end: add(facts.trailer_at, TRAILER_LEN)?,
            method,
            signed,
            interrupted,
            dirty: BTreeMap::new(),
            dirty_bytes: 0,
            clean: BTreeMap::new(),
            clean_bytes: 0,
            dirty_max: DIRTY_MAX,
        })
    }

    fn facts(&self) -> Facts {
        Facts {
            method: self.method.name(),
            signed: self.signed,
            checksummed: self.fork_crc.is_some() || self.mishes.iter().any(|m| m.crc.is_some()),
            interrupted: self.interrupted,
        }
    }

    /// The range of the unit that holds byte `pos`: the dirty one, or the one
    /// its chunk gives.
    fn unit_range(&self, pos: u64) -> Result<(u64, u64)> {
        if let Some((&start, unit)) = self.dirty.range(..=pos).next_back() {
            let end = add(start, unit.len())?;
            if pos < end {
                return Ok((start, end));
            }
        }
        let chunks = &self.base.chunks;
        let i = chunks.partition_point(|c| c.end <= pos);
        let c = chunks
            .get(i)
            .filter(|c| c.start <= pos)
            .ok_or_else(|| inconsistent("a sector has no chunk"))?;
        if c.codec.is_compressed() {
            return Ok((c.start, c.end));
        }
        let cell = pos.checked_div(UNIT).unwrap_or(0);
        let low = mul(cell, UNIT)?;
        let high = add(low, UNIT)?;
        Ok((c.start.max(low), c.end.min(high)))
    }

    /// Makes the unit `start..end` dirty, reading it from the image.
    fn load(&mut self, start: u64, end: u64) -> Result<()> {
        if self.dirty.contains_key(&start) {
            return Ok(());
        }
        let len = sub(end, start)?;
        // A committed unit of the same range is the bytes already.
        if self.clean.get(&start).is_some_and(|u| u.len() == len)
            && let Some(unit) = self.clean.remove(&start)
        {
            self.clean_bytes = self.clean_bytes.saturating_sub(unit.len());
            self.dirty_bytes = add(self.dirty_bytes, unit.len())?;
            self.dirty.insert(start, unit);
            return Ok(());
        }
        // Anything else that overlaps is dropped: the image has the truth.
        let overlapping: Vec<u64> = self
            .clean
            .range(..end)
            .rev()
            .take_while(|(s, u)| s.saturating_add(u.len()) > start)
            .map(|(&s, _)| s)
            .collect();
        for s in overlapping {
            if let Some(u) = self.clean.remove(&s) {
                self.clean_bytes = self.clean_bytes.saturating_sub(u.len());
            }
        }
        let mut data = vec![0u8; usz(len)?];
        self.base.read_at(start, &mut data)?;
        let chunks = &self.base.chunks;
        let i = chunks.partition_point(|c| c.end <= start);
        let from = chunks.get(i).map(|c| c.codec);
        let ignore = chunks.get(i).is_some_and(|c| c.ignore);
        let raw_before = crc::raw(&data);
        self.dirty_bytes = add(self.dirty_bytes, len)?;
        self.dirty.insert(
            start,
            Unit {
                data,
                raw_before,
                from,
                ignore,
            },
        );
        Ok(())
    }

    /// The checksum of `mish` read from the image as it is now, changes that
    /// are waiting included.
    fn sum_block(&self, mish: &Mish) -> Result<u32> {
        let (start, _) = mish.byte_range()?;
        let mut state = !0u32;
        let mut buf = vec![0u8; usz(UNIT)?];
        for e in mish
            .entries
            .iter()
            .filter(|e| e.covers() && e.kind != kind::IGNORE)
        {
            let mut at = add(start, mul(e.sector, SECTOR)?)?;
            let end = add(at, mul(e.sectors, SECTOR)?)?;
            // Bounded: `at` grows by at least one byte per pass.
            while at < end {
                let n = usz(sub(end, at)?)?.min(buf.len());
                let part = buf.get_mut(..n).ok_or_else(|| inconsistent("buffer"))?;
                self.read(at, part)?;
                state = crc::update(state, part);
                at = add(at, len64(n))?;
            }
        }
        Ok(!state)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.base.len)?;
        self.base.read_at(offset, buf)?;
        let end = add(offset, len64(buf.len()))?;
        for map in [&self.clean, &self.dirty] {
            for (&start, unit) in map.range(..end).rev() {
                let unit_end = add(start, unit.len())?;
                if unit_end <= offset {
                    break;
                }
                let from = offset.max(start);
                let to = end.min(unit_end);
                let src = unit
                    .data
                    .get(usz(sub(from, start)?)?..usz(sub(to, start)?)?)
                    .ok_or_else(|| inconsistent("a unit is shorter than its range"))?;
                let dst = buf
                    .get_mut(usz(sub(from, offset)?)?..usz(sub(to, offset)?)?)
                    .ok_or_else(|| inconsistent("a read is shorter than its range"))?;
                dst.copy_from_slice(src);
            }
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.base.len)?;
        let mut pos = offset;
        let mut rest = buf;
        // Bounded: every pass takes at least one byte of `rest`.
        while !rest.is_empty() {
            let (start, end) = self.unit_range(pos)?;
            self.load(start, end)?;
            let n = usz(sub(end, pos)?)?.min(rest.len());
            let (head, tail) = rest.split_at(n);
            // A clean copy of this range is stale now.
            let at = usz(sub(pos, start)?)?;
            let unit = self
                .dirty
                .get_mut(&start)
                .ok_or_else(|| inconsistent("a unit went missing"))?;
            unit.data
                .get_mut(at..at.saturating_add(n))
                .ok_or_else(|| inconsistent("a write is longer than its unit"))?
                .copy_from_slice(head);
            pos = add(pos, len64(n))?;
            rest = tail;
        }
        Ok(())
    }
}

/// A piece to store: part of a unit.
struct Piece {
    start: u64,
    end: u64,
    unit: usize,
    from: usize,
    to: usize,
    method: Method,
}

/// A piece, stored.
struct Stored {
    kind: u32,
    payload: Vec<u8>,
    offset: u64,
}

fn store_all(units: &[(&u64, &Unit)], pieces: &[Piece]) -> Vec<(u32, Vec<u8>)> {
    let data_of = |p: &Piece| -> &[u8] {
        units
            .get(p.unit)
            .and_then(|(_, u)| u.data.get(p.from..p.to))
            .unwrap_or_default()
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_THREADS)
        .min(pieces.len())
        .max(1);
    if threads == 1 {
        return pieces.iter().map(|p| store(p.method, data_of(p))).collect();
    }
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, (u32, Vec<u8>))> = Vec::with_capacity(pieces.len());
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    // Bounded: `next` only grows and the loop ends past the end.
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(p) = pieces.get(i) else { break };
                        mine.push((i, store(p.method, data_of(p))));
                    }
                    mine
                })
            })
            .collect();
        for w in workers {
            if let Ok(part) = w.join() {
                done.extend(part);
            }
        }
    });
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

/// The entries of one block after its chunks `pieces` were stored again.
fn rebuild(mish: &Mish, pieces: &[(&Piece, &Stored)]) -> Result<Vec<Entry>> {
    let (mish_start, _) = mish.byte_range()?;
    let sector_of =
        |byte: u64| -> Result<u64> { sub(byte.checked_div(SECTOR).unwrap_or(0), mish.first) };
    let mut out = Vec::with_capacity(mish.entries.len().saturating_add(pieces.len()));
    let mut pi = 0usize;
    for e in &mish.entries {
        if !e.covers() {
            out.push(*e);
            continue;
        }
        let es = add(mish_start, mul(e.sector, SECTOR)?)?;
        let ee = add(es, mul(e.sectors, SECTOR)?)?;
        let compressed = !e.is_empty_kind() && e.kind != kind::RAW;
        let mut cur = es;
        let mut touched = false;
        while let Some((p, s)) = pieces.get(pi).filter(|(p, _)| p.start < ee) {
            if p.start < cur {
                return Err(inconsistent("pieces overlap"));
            }
            if p.start > cur {
                if compressed {
                    return Err(inconsistent("a compressed chunk is cut by a piece"));
                }
                out.push(part(e, es, cur, p.start, mish.first)?);
            }
            touched = true;
            out.push(Entry {
                kind: s.kind,
                comment: e.comment,
                sector: sector_of(p.start)?,
                sectors: sub(p.end, p.start)?.checked_div(SECTOR).unwrap_or(0),
                offset: s.offset,
                length: len64(s.payload.len()),
            });
            cur = p.end;
            pi = pi.saturating_add(1);
        }
        if !touched {
            out.push(*e);
            continue;
        }
        if cur < ee {
            if compressed {
                return Err(inconsistent("a compressed chunk is cut by a piece"));
            }
            out.push(part(e, es, cur, ee, mish.first)?);
        }
    }
    if pi != pieces.len() {
        return Err(inconsistent("a piece is outside the chunks of its block"));
    }
    Ok(out)
}

/// The part `from..to` (disk bytes) of the raw or empty entry `e`, whose
/// first byte is `es`.
fn part(e: &Entry, es: u64, from: u64, to: u64, first: u64) -> Result<Entry> {
    let sector = sub(from.checked_div(SECTOR).unwrap_or(0), first)?;
    let bytes = sub(to, from)?;
    let (offset, length) = if e.is_empty_kind() {
        (e.offset, 0)
    } else {
        (add(e.offset, sub(from, es)?)?, bytes)
    };
    Ok(Entry {
        kind: e.kind,
        comment: e.comment,
        sector,
        sectors: bytes.checked_div(SECTOR).unwrap_or(0),
        offset,
        length,
    })
}

/// A disk image that can be written and keeps its structure whole (see the
/// module documentation).
pub struct UdifWriter {
    file: Arc<dyn BlockTarget>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for UdifWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdifWriter").finish_non_exhaustive()
    }
}

impl UdifWriter {
    /// Opens the image in `file` for writing.
    ///
    /// When the file does not end in a trailer (a save was cut off), it is
    /// cut back to the last intact one, the image as it was. Fails with
    /// [`Error::ReadOnly`] (and a reason) for an image the module
    /// documentation refuses, with the errors of [`UdifSource::new`] for a
    /// damaged one.
    pub fn new(file: Arc<dyn BlockTarget>) -> Result<Self> {
        let as_source: Arc<dyn BlockSource> = file.clone();
        let inner = Inner::open(&as_source)?;
        if inner.interrupted {
            file.set_len(inner.end)?;
            file.flush()?;
        }
        Ok(Self {
            file,
            inner: Mutex::new(Inner {
                interrupted: false,
                ..inner
            }),
        })
    }

    /// Reads `file` (opened read-only) and says what writing it would do, or
    /// why it is refused. Opens nothing for writing.
    pub fn check(file: Arc<dyn BlockSource>) -> Result<Facts> {
        Inner::open(&file).map(|i| i.facts())
    }

    /// What writing this image does: see [`Facts`].
    pub fn facts(&self) -> Facts {
        self.lock().facts()
    }

    /// Bytes of the image's file, the dead ones included.
    pub fn file_len(&self) -> u64 {
        self.lock().end
    }

    /// Commits when more than `bytes` of decoded data are waiting. For tests.
    #[doc(hidden)]
    pub fn set_dirty_limit(&self, bytes: u64) {
        self.lock().dirty_max = bytes;
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores every changed unit and makes the new image the committed one.
    fn commit(&self, g: &mut Inner) -> Result<()> {
        if g.dirty.is_empty() {
            return Ok(());
        }
        let units: Vec<(&u64, &Unit)> = g.dirty.iter().collect();

        // 1. Pieces, stored.
        let mut pieces = Vec::new();
        for (i, &(&start, unit)) in units.iter().enumerate() {
            let method = match unit.from {
                Some(c) if c.is_compressed() => Method::of(c),
                _ => g.method,
            };
            let mut from = 0usize;
            let mut at = start;
            // Bounded: `from` grows by at least one byte per pass.
            while from < unit.data.len() {
                let n = usz(UNIT)?.min(unit.data.len().saturating_sub(from));
                let to = from.saturating_add(n);
                pieces.push(Piece {
                    start: at,
                    end: add(at, len64(n))?,
                    unit: i,
                    from,
                    to,
                    method,
                });
                at = add(at, len64(n))?;
                from = to;
            }
        }
        let coded = store_all(&units, &pieces);

        // 2. Where everything goes: chunk data from the end of the file.
        let old_end = g.end;
        let mut offset = old_end;
        let mut stored = Vec::with_capacity(coded.len());
        for (p, (kind, payload)) in pieces.iter().zip(coded) {
            // An unit that was skipped by the checksums stays skipped while
            // it holds nothing.
            let kind = if units.get(p.unit).is_some_and(|(_, u)| u.ignore) && kind == kind::ZERO {
                kind::IGNORE
            } else {
                kind
            };
            let at = offset;
            offset = add(offset, len64(payload.len()))?;
            stored.push(Stored {
                kind,
                payload,
                offset: at,
            });
        }
        let fork_end = offset;
        let mut mishes = g.mishes.clone();
        let mut touched = vec![false; mishes.len()];

        // The blocks by position (the file may list them in any order).
        let mut ranges: Vec<(u64, u64, usize)> = Vec::with_capacity(mishes.len());
        for (i, m) in mishes.iter().enumerate() {
            let (s, e) = m.byte_range()?;
            if e > s {
                ranges.push((s, e, i));
            }
        }
        ranges.sort_unstable();
        let block_of = |byte: u64| -> Result<usize> {
            let k = ranges.partition_point(|r| r.1 <= byte);
            ranges
                .get(k)
                .filter(|r| r.0 <= byte)
                .map(|r| r.2)
                .ok_or_else(|| inconsistent("a unit is outside every block"))
        };

        let mut per_block: Vec<Vec<(&Piece, &Stored)>> = vec![Vec::new(); mishes.len()];
        // A block whose sectors were skipped by its checksum (an "ignore"
        // chunk) and are data now has to be summed again whole.
        let mut sum_again = vec![false; mishes.len()];
        for (p, s) in pieces.iter().zip(&stored) {
            let b = block_of(p.start)?;
            if let Some(list) = per_block.get_mut(b) {
                list.push((p, s));
            }
            let skipped = units.get(p.unit).is_some_and(|(_, u)| u.ignore);
            if skipped
                && s.kind != kind::IGNORE
                && let Some(f) = sum_again.get_mut(b)
            {
                *f = true;
            }
        }
        for (b, list) in per_block.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            let mish = mishes
                .get_mut(b)
                .ok_or_else(|| inconsistent("block index"))?;
            mish.entries = rebuild(mish, list)?;
            mish.check_tiling()?;
            if let Some(t) = touched.get_mut(b) {
                *t = true;
            }
        }
        // Checksums. A block's covers the decoded bytes of its chunks in
        // order, "ignore" chunks left out (measured on `fstool`'s images,
        // whose `verify` is the reference; not written down by Apple that
        // this author could read).
        for &(&start, unit) in &units {
            let b = block_of(start)?;
            if sum_again.get(b).copied().unwrap_or(false) || unit.ignore {
                continue;
            }
            let old = g.mishes.get(b).ok_or_else(|| inconsistent("block index"))?;
            let end = add(start, unit.len())?;
            let after = old.summed_after(end)?;
            let now = crc::raw(&unit.data);
            let mish = mishes
                .get_mut(b)
                .ok_or_else(|| inconsistent("block index"))?;
            if let Some(c) = mish.crc {
                mish.crc = Some(crc::changed(c, unit.raw_before, now, after));
            }
        }
        for (b, again) in sum_again.iter().enumerate() {
            if !*again {
                continue;
            }
            let mish = mishes.get(b).ok_or_else(|| inconsistent("block index"))?;
            if mish.crc.is_some() {
                let sum = g.sum_block(mish)?;
                if let Some(m) = mishes.get_mut(b) {
                    m.crc = Some(sum);
                }
            }
        }
        let mut chunk_total = 0u64;
        for m in &mishes {
            chunk_total = add(chunk_total, len64(m.entries.len()))?;
        }
        if chunk_total > MAX_CHUNKS {
            return Err(refuse("this disk image would have too many chunks"));
        }
        let buffer_sectors = {
            let widest = pieces
                .iter()
                .map(|p| {
                    p.end
                        .saturating_sub(p.start)
                        .checked_div(SECTOR)
                        .unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
            u32::try_from(widest.saturating_add(8)).unwrap_or(BUFFER_SECTORS)
        };

        // 3. The property list.
        let mut xml = Vec::with_capacity(g.xml.len());
        let mut last = 0usize;
        for (i, (span, mish)) in g.spans.iter().zip(&mishes).enumerate() {
            if !touched.get(i).copied().unwrap_or(false) {
                continue;
            }
            xml.extend_from_slice(g.xml.get(last..span.0).unwrap_or_default());
            let old = g.xml.get(span.0..span.1).unwrap_or_default();
            xml.extend_from_slice(&encode_like(old, &mish.to_bytes(buffer_sectors)?));
            last = span.1;
        }
        xml.extend_from_slice(g.xml.get(last..).unwrap_or_default());
        let spans = blkx_spans(&xml)
            .filter(|s| s.len() == mishes.len())
            .ok_or_else(|| inconsistent("the new property list lost its block table"))?;

        let xml_at = fork_end;
        let xml_end = add(xml_at, len64(xml.len()))?;
        let slot = mul(xml_end.div_ceil(SECTOR), SECTOR)?;
        let total = add(slot, TRAILER_LEN)?;

        // The checksums of the data fork and of the whole image.
        let mut koly = g.koly;
        put_u64(&mut koly, 32, fork_end)?;
        put_u64(&mut koly, 216, xml_at)?;
        put_u64(&mut koly, 224, len64(xml.len()))?;
        // A code signature is not carried over.
        put_u64(&mut koly, 296, 0)?;
        put_u64(&mut koly, 304, 0)?;
        if let Some(old) = g.fork_crc {
            let mut state = !0u32;
            let mut at = g.fork_end;
            let mut buf = vec![0u8; usz(UNIT)?];
            // Bounded: `at` grows by at least one byte per pass.
            while at < old_end {
                let n = usz(sub(old_end, at)?)?.min(buf.len());
                let part = buf.get_mut(..n).ok_or_else(|| inconsistent("buffer"))?;
                self.file.read_at(at, part)?;
                state = crc::update(state, part);
                at = add(at, len64(n))?;
            }
            for s in &stored {
                state = crc::update(state, &s.payload);
            }
            let new = crc::combine(old, !state, sub(fork_end, g.fork_end)?);
            put_u32(&mut koly, 88, new)?;
        }
        if g.master {
            put_u32(&mut koly, 360, crc_of_mishes(&mishes))?;
        }

        // 4. Write it, in an order a cut cannot hurt.
        let rollback = |file: &Arc<dyn BlockTarget>| {
            let _ = file.set_len(old_end);
        };
        self.file.set_len(total)?;
        let mut committed = false;
        let result = (|| -> Result<()> {
            self.file.write_at(slot, &g.koly)?;
            self.file.flush()?;
            let mut batch: Vec<u8> = Vec::new();
            let mut batch_at = old_end;
            for s in &stored {
                if s.payload.is_empty() {
                    continue;
                }
                batch.extend_from_slice(&s.payload);
                if batch.len() >= (4 << 20) {
                    self.file.write_at(batch_at, &batch)?;
                    batch_at = add(batch_at, len64(batch.len()))?;
                    batch.clear();
                }
            }
            if !batch.is_empty() {
                self.file.write_at(batch_at, &batch)?;
            }
            self.file.write_at(xml_at, &xml)?;
            self.file.flush()?;
            committed = true;
            self.file.write_at(slot, &koly)?;
            self.file.flush()
        })();
        if let Err(e) = result {
            // Before the new trailer went in, the file goes back to its old
            // length; after, whatever it holds is for the next open to judge.
            if !committed {
                rollback(&self.file);
            }
            return Err(e);
        }

        // 5. The committed image is the new one. A unit that was skipped by
        // the checksums is skipped still only if it is stored as nothing.
        let mut still_ignored = vec![true; units.len()];
        for (p, st) in pieces.iter().zip(&stored) {
            if st.kind != kind::IGNORE
                && let Some(f) = still_ignored.get_mut(p.unit)
            {
                *f = false;
            }
        }
        let as_source: Arc<dyn BlockSource> = self.file.clone();
        g.base = UdifSource::new(as_source)?;
        g.mishes = mishes;
        g.xml = xml;
        g.spans = spans;
        g.koly = koly;
        g.fork_end = fork_end;
        if g.fork_crc.is_some() {
            g.fork_crc = be_u32(&koly, 88);
        }
        g.end = total;
        let dirty = std::mem::take(&mut g.dirty);
        g.dirty_bytes = 0;
        for (i, (start, mut unit)) in dirty.into_iter().enumerate() {
            unit.raw_before = crc::raw(&unit.data);
            unit.ignore = still_ignored.get(i).copied().unwrap_or(false);
            if g.clean_bytes.saturating_add(unit.len()) <= CLEAN_MAX {
                g.clean_bytes = g.clean_bytes.saturating_add(unit.len());
                g.clean.insert(start, unit);
            }
        }
        Ok(())
    }
}

impl BlockSource for UdifWriter {
    fn len(&self) -> u64 {
        self.lock().base.len
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.lock().read(offset, buf)
    }
}

impl BlockTarget for UdifWriter {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let mut g = self.lock();
        g.write(offset, buf)?;
        if g.dirty_bytes > g.dirty_max {
            self.commit(&mut g)?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        let mut g = self.lock();
        self.commit(&mut g)?;
        drop(g);
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udif::is_udif;
    use crate::udif::tests::{Block, ChunkSpec, build, pattern};
    use atlas_fs_core::io::block::{MemSource, MemTarget};

    fn writer(bytes: Vec<u8>) -> (Arc<MemTarget>, UdifWriter) {
        let mem = Arc::new(MemTarget::new(bytes));
        let w = UdifWriter::new(mem.clone()).unwrap();
        (mem, w)
    }

    fn reopen(mem: &MemTarget) -> UdifSource {
        UdifSource::new(Arc::new(MemSource::new(mem.snapshot()))).unwrap()
    }

    fn all(s: &dyn BlockSource) -> Vec<u8> {
        let mut out = vec![0u8; usize::try_from(s.len()).unwrap()];
        s.read_at(0, &mut out).unwrap();
        out
    }

    /// Four methods, a raw chunk and empty ones, over 64 sectors.
    fn mixed() -> crate::udif::tests::Built {
        build(
            &[Block {
                first: 0,
                chunks: vec![
                    ChunkSpec::empty(kind::ZERO, 0, 4),
                    ChunkSpec::zlib(4, pattern(8 * 512, 1)),
                    ChunkSpec::bzip2(12, pattern(8 * 512, 2)),
                    ChunkSpec::lzfse(20, pattern(8 * 512, 3)),
                    ChunkSpec::lzma(28, pattern(8 * 512, 4)),
                    ChunkSpec::raw(36, pattern(4 * 512, 5)),
                    ChunkSpec::empty(kind::IGNORE, 40, 20),
                    ChunkSpec::empty(kind::TERMINATOR, 60, 0),
                ],
            }],
            60,
        )
    }

    #[test]
    fn reads_what_the_reader_reads_and_a_write_survives_a_commit() {
        let built = mixed();
        let (mem, w) = writer(built.bytes.clone());
        assert_eq!(all(&w), built.disk);
        assert_eq!(w.facts().method, "zlib");
        // Writes into every kind of chunk, one across two.
        let mut want = built.disk.clone();
        let edits: [(u64, &[u8]); 6] = [
            (10, b"into an empty chunk"),
            (4 * 512 + 5, b"into zlib"),
            (12 * 512 - 3, b"across zlib and bzip2"),
            (20 * 512 + 100, b"into lzfse"),
            (30 * 512, b"into xz"),
            (38 * 512 + 1, b"into raw"),
        ];
        for (at, data) in edits {
            w.write_at(at, data).unwrap();
            want[usize::try_from(at).unwrap()..][..data.len()].copy_from_slice(data);
        }
        assert_eq!(all(&w), want, "before the commit");
        w.write_at(45 * 512, b"into an ignore chunk").unwrap();
        want[45 * 512..45 * 512 + 20].copy_from_slice(b"into an ignore chunk");
        w.flush().unwrap();
        assert_eq!(all(&w), want, "after the commit");
        let again = reopen(&mem);
        assert_eq!(all(&again), want, "a fresh reader");
        // The file ends in a trailer and still holds the old image's bytes.
        let bytes = mem.snapshot();
        assert_eq!(&bytes[bytes.len() - 512..][..4], b"koly");
        assert!(bytes.len() > built.bytes.len());
        assert_eq!(&bytes[..built.data_fork.len()], &built.data_fork[..]);
    }

    /// The image with CRC-32 checksums in the trailer and every block, as
    /// `fstool` makes them: a block's covers its chunks but "ignore" ones.
    fn checked(built: &crate::udif::tests::Built) -> Vec<u8> {
        let mut mishes = Vec::new();
        let mut sums = Vec::new();
        for m in &built.mishes {
            let p = Mish::parse(m).unwrap();
            let (start, _) = p.byte_range().unwrap();
            let mut stream = Vec::new();
            for e in p
                .entries
                .iter()
                .filter(|e| e.covers() && e.kind != kind::IGNORE)
            {
                let at = (start + e.sector * 512) as usize;
                stream.extend_from_slice(&built.disk[at..at + (e.sectors * 512) as usize]);
            }
            let c = crc::crc32(&stream);
            sums.push(c);
            let mut b = m.clone();
            b[64..68].copy_from_slice(&2u32.to_be_bytes());
            b[68..72].copy_from_slice(&32u32.to_be_bytes());
            b[72..76].copy_from_slice(&c.to_be_bytes());
            mishes.push(b);
        }
        let xml = crate::udif::tests::plist_xml(&mishes);
        let mut bytes =
            crate::udif::tests::assemble(&built.data_fork, xml.as_bytes(), built.sectors);
        let k = bytes.len() - 512;
        let master: Vec<u8> = sums.iter().flat_map(|c| c.to_be_bytes()).collect();
        for (at, c) in [
            (80, crc::crc32(&built.data_fork)),
            (352, crc::crc32(&master)),
        ] {
            bytes[k + at..k + at + 4].copy_from_slice(&2u32.to_be_bytes());
            bytes[k + at + 4..k + at + 8].copy_from_slice(&32u32.to_be_bytes());
            bytes[k + at + 8..k + at + 12].copy_from_slice(&c.to_be_bytes());
        }
        bytes
    }

    /// What `fstool verify` does: every recorded checksum against the image.
    fn check_sums(bytes: &[u8]) -> std::result::Result<(), String> {
        let src =
            UdifSource::new(Arc::new(MemSource::new(bytes.to_vec()))).map_err(|e| e.to_string())?;
        let koly = &bytes[src.fork.trailer_at as usize..][..512];
        let fork = crc::crc32(&bytes[..src.fork.data_end as usize]);
        if be_u32(koly, 80) == Some(2) && be_u32(koly, 88) != Some(fork) {
            return Err("data fork checksum".into());
        }
        let xml = &bytes[src.fork.xml.0 as usize..src.fork.xml.1 as usize];
        let root = plist::parse(xml).map_err(|e| e.to_string())?;
        let blkx = root
            .get("resource-fork")
            .unwrap()
            .get("blkx")
            .unwrap()
            .as_array()
            .unwrap();
        let mut sums = Vec::new();
        for entry in blkx {
            let mish = Mish::parse(entry.get("Data").unwrap().as_data().unwrap())
                .map_err(|e| e.to_string())?;
            let Some(recorded) = mish.crc else { continue };
            let (start, _) = mish.byte_range().unwrap();
            let mut stream = Vec::new();
            for e in mish
                .entries
                .iter()
                .filter(|e| e.covers() && e.kind != kind::IGNORE)
            {
                let mut part = vec![0u8; (e.sectors * 512) as usize];
                src.read_at(start + e.sector * 512, &mut part).unwrap();
                stream.extend_from_slice(&part);
            }
            if crc::crc32(&stream) != recorded {
                return Err(format!("block at sector {} checksum", mish.first));
            }
            sums.push(recorded);
        }
        if be_u32(koly, 352) == Some(2) {
            let master: Vec<u8> = sums.iter().flat_map(|c| c.to_be_bytes()).collect();
            if be_u32(koly, 360) != Some(crc::crc32(&master)) {
                return Err("master checksum".into());
            }
        }
        Ok(())
    }

    /// Two blocks and an "ignore" gap between them.
    fn partitioned() -> crate::udif::tests::Built {
        build(
            &[
                Block {
                    first: 0,
                    chunks: vec![
                        ChunkSpec::zlib(0, pattern(8 * 512, 1)),
                        ChunkSpec::empty(kind::ZERO, 8, 8),
                    ],
                },
                Block {
                    first: 16,
                    chunks: vec![ChunkSpec::empty(kind::IGNORE, 0, 16)],
                },
                Block {
                    first: 32,
                    chunks: vec![
                        ChunkSpec::bzip2(0, pattern(16 * 512, 2)),
                        ChunkSpec::raw(16, pattern(8 * 512, 3)),
                        ChunkSpec::empty(kind::TERMINATOR, 24, 0),
                    ],
                },
            ],
            56,
        )
    }

    fn put(want: &mut [u8], w: &UdifWriter, at: u64, data: &[u8]) {
        w.write_at(at, data).unwrap();
        want[at as usize..][..data.len()].copy_from_slice(data);
    }

    #[test]
    fn checksums_stay_right_through_commits() {
        for built in [mixed(), partitioned()] {
            let image = checked(&built);
            check_sums(&image).unwrap();
            let (mem, w) = writer(image);
            let mut want = built.disk.clone();
            // Several commits; the second one writes into an "ignore" block and
            // an empty one, then zeros the first back.
            put(&mut want, &w, 100, b"first");
            put(&mut want, &w, 3000, &[7u8; 700]);
            w.flush().unwrap();
            check_sums(&mem.snapshot()).unwrap();
            if built.sectors == 56 {
                put(&mut want, &w, 17 * 512 + 3, b"into the ignore block");
                put(&mut want, &w, 9 * 512, b"into zero fill");
                w.flush().unwrap();
                check_sums(&mem.snapshot()).unwrap();
                // Back to nothing: the block is empty chunks now, which its checksum sums.
                put(&mut want, &w, 17 * 512 + 3, &[0u8; 21]);
                w.flush().unwrap();
                check_sums(&mem.snapshot()).unwrap();
            }
            put(&mut want, &w, 100, &[0u8; 5]);
            put(&mut want, &w, 0, &vec![0xAA; 4096]);
            w.flush().unwrap();
            check_sums(&mem.snapshot()).unwrap();
            assert_eq!(all(&reopen(&mem)), want);
        }
    }

    #[test]
    fn a_save_cut_anywhere_leaves_the_old_image_or_the_new_one() {
        use atlas_fs_core::testkit::{CutMode, run_crash_cuts};
        for built in [mixed(), partitioned()] {
            let image = checked(&built);
            let old = built.disk.clone();
            let mut new = old.clone();
            let edits: [(u64, &[u8]); 3] = [(5, b"a"), (4000, &[9u8; 900]), (20_000, b"cut me")];
            for (at, d) in edits {
                new[at as usize..][..d.len()].copy_from_slice(d);
            }
            for mode in [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector] {
                let report = run_crash_cuts(
                    mode,
                    &mut || image.clone(),
                    &mut |target| {
                        let w = UdifWriter::new(target)?;
                        for (at, d) in edits {
                            w.write_at(at, d)?;
                        }
                        w.flush()
                    },
                    &mut |after, bytes| {
                        check_sums(bytes).map_err(|e| e.to_string())?;
                        let disk = all(&reopen(&MemTarget::new(bytes.to_vec())));
                        if disk != old && disk != new {
                            return Err("neither the old image nor the new one".into());
                        }
                        // The writer opens what was left, and a save then works.
                        let mem = Arc::new(MemTarget::new(bytes.to_vec()));
                        let w = UdifWriter::new(mem.clone()).map_err(|e| e.to_string())?;
                        w.write_at(8, b"again").map_err(|e| e.to_string())?;
                        w.flush().map_err(|e| e.to_string())?;
                        check_sums(&mem.snapshot()).map_err(|e| format!("after {after}: {e}"))?;
                        Ok(())
                    },
                )
                .unwrap();
                assert!(report.is_clean(), "{mode:?}: {report}");
                assert!(report.writes >= 4, "{mode:?}: {}", report.writes);
            }
        }
    }

    #[test]
    fn a_file_that_grew_and_was_cut_is_the_old_image() {
        let built = mixed();
        let image = checked(&built);
        let mut grown = image.clone();
        grown.resize(image.len() + 5000, 0);
        // Read-only readers see the old image.
        assert_eq!(
            all(&UdifSource::new(Arc::new(MemSource::new(grown.clone()))).unwrap()),
            built.disk
        );
        let facts = UdifWriter::check(Arc::new(MemSource::new(grown.clone()))).unwrap();
        assert!(facts.interrupted && facts.checksummed && !facts.signed);
        // The writer cuts it back.
        let mem = Arc::new(MemTarget::new(grown));
        let w = UdifWriter::new(mem.clone()).unwrap();
        assert_eq!(mem.snapshot(), image);
        assert!(!w.facts().interrupted);
        // A file that ends in noise and has no earlier trailer is not an image.
        assert!(UdifSource::new(Arc::new(MemSource::new(vec![7u8; 4096]))).is_err());
    }

    #[test]
    fn only_zeros_after_a_trailer_are_a_cut_off_save() {
        let built = mixed();
        let (mem, w) = writer(checked(&built));
        // Two saves leave an older trailer inside the data fork.
        w.write_at(0, b"one").unwrap();
        w.flush().unwrap();
        w.write_at(1000, b"two").unwrap();
        w.flush().unwrap();
        let good = mem.snapshot();
        let k = good.len() - 512;
        // Zeros after the last trailer: the last save, whole.
        let mut zeros = good.clone();
        zeros.resize(good.len() + 70_000, 0);
        assert!(is_udif(&MemSource::new(zeros.clone())));
        assert_eq!(
            all(&UdifSource::new(Arc::new(MemSource::new(zeros))).unwrap()).len(),
            60 * 512
        );
        // A damaged last trailer is not "a cut-off save": the reader and the
        // writer refuse it, and the writer leaves the file alone.
        for damage in [0usize, 4, 32, 224, 496] {
            let mut bad = good.clone();
            bad[k + damage] ^= 0x55;
            if damage == 0 || damage == 32 || damage == 224 {
                assert!(
                    UdifSource::new(Arc::new(MemSource::new(bad.clone()))).is_err(),
                    "{damage}"
                );
                let mem = Arc::new(MemTarget::new(bad.clone()));
                assert!(UdifWriter::new(mem.clone()).is_err(), "{damage}");
                assert_eq!(mem.snapshot(), bad);
                assert_eq!(is_udif(&MemSource::new(bad)), damage != 0);
            }
        }
        // Garbage after the trailer is refused whatever it is.
        let mut junk = good.clone();
        junk.extend_from_slice(&[0x11; 700]);
        assert!(UdifSource::new(Arc::new(MemSource::new(junk))).is_err());
    }

    #[test]
    fn refusals_say_why_and_write_nothing() {
        let built = mixed();
        let image = checked(&built);
        let k = image.len() - 512;
        let refused = |bytes: Vec<u8>| {
            let mem = Arc::new(MemTarget::new(bytes.clone()));
            let r = UdifWriter::new(mem.clone());
            assert!(matches!(r, Err(Error::ReadOnly { .. })), "{r:?}");
            assert_eq!(mem.snapshot(), bytes);
        };
        // MD5 in the trailer (type 4) and in the master slot.
        for at in [80usize, 352] {
            let mut b = image.clone();
            b[k + at..k + at + 4].copy_from_slice(&4u32.to_be_bytes());
            refused(b);
        }
        // A data fork that does not start at 0.
        let mut b = image.clone();
        b[k + 24..k + 32].copy_from_slice(&512u64.to_be_bytes());
        assert!(UdifWriter::new(Arc::new(MemTarget::new(b))).is_err());
        // A master checksum that is not the one of the blocks' checksums.
        let mut b = image.clone();
        b[k + 360] ^= 1;
        refused(b);
        // A block with a data offset of its own.
        let mut m = built.mishes[0].clone();
        m[24..32].copy_from_slice(&512u64.to_be_bytes());
        assert!(UdifWriter::new(Arc::new(MemTarget::new(built.with_mishes(&[m])))).is_err());
        // Chunks out of order, and a gap in the disk.
        let swapped = build(
            &[Block {
                first: 0,
                chunks: vec![
                    ChunkSpec::raw(4, pattern(4 * 512, 1)),
                    ChunkSpec::raw(0, pattern(4 * 512, 2)),
                ],
            }],
            8,
        );
        refused(swapped.bytes);
        let gap = build(
            &[Block {
                first: 0,
                chunks: vec![ChunkSpec::raw(0, pattern(4 * 512, 1))],
            }],
            8,
        );
        refused(gap.bytes);
    }

    #[test]
    fn a_signature_is_dropped_and_said() {
        let built = mixed();
        let mut image = checked(&built);
        let k = image.len() - 512;
        image[k + 296..k + 304].copy_from_slice(&100u64.to_be_bytes());
        image[k + 304..k + 312].copy_from_slice(&64u64.to_be_bytes());
        let (mem, w) = writer(image);
        assert!(w.facts().signed);
        w.write_at(0, b"x").unwrap();
        w.flush().unwrap();
        let bytes = mem.snapshot();
        let koly = &bytes[bytes.len() - 512..];
        assert_eq!(&koly[296..312], &[0u8; 16]);
        check_sums(&bytes).unwrap();
    }

    #[test]
    fn a_big_chunk_comes_back_in_pieces_and_a_small_limit_commits_early() {
        let built = build(
            &[Block {
                first: 0,
                chunks: vec![
                    ChunkSpec::zlib(0, pattern(3 << 20, 4)),
                    ChunkSpec::empty(kind::ZERO, 6144, 4096),
                ],
            }],
            10240,
        );
        let (mem, w) = writer(checked(&built));
        w.set_dirty_limit(1);
        let mut want = built.disk.clone();
        put(&mut want, &w, 2_000_000, b"deep in the first chunk");
        put(&mut want, &w, (3 << 20) + 700_000, b"in the empty part");
        let bytes = mem.snapshot();
        check_sums(&bytes).unwrap();
        assert_eq!(all(&reopen(&mem)), want);
        // The 3 MiB chunk is three pieces of 1 MiB now, the empty one three
        // parts around one cell.
        let src = reopen(&mem);
        assert!(src.chunk_count() >= 5, "{}", src.chunk_count());
    }

    #[test]
    fn many_small_saves_stay_bounded_and_right() {
        let built = mixed();
        let (mem, w) = writer(checked(&built));
        let mut want = built.disk.clone();
        let before = mem.snapshot().len();
        for i in 0..50u64 {
            put(&mut want, &w, i * 97 % 20_000, &[i as u8; 33]);
            w.flush().unwrap();
        }
        let bytes = mem.snapshot();
        check_sums(&bytes).unwrap();
        assert_eq!(all(&reopen(&mem)), want);
        // Each save adds its changed pieces and one property list; nothing
        // is reclaimed. 50 saves of a tiny image stay within a few hundred KiB.
        assert!(
            bytes.len() - before < 600 << 10,
            "{} bytes added",
            bytes.len() - before
        );
    }

    #[test]
    fn hostile_images_never_panic() {
        let built = checked(&mixed());
        for at in (0..built.len()).step_by(37).take(400) {
            let mut b = built.clone();
            b[at] ^= 0xFF;
            let _ = UdifWriter::new(Arc::new(MemTarget::new(b)));
        }
        for len in [0usize, 1, 511, 512, 513, 4096] {
            assert!(UdifWriter::new(Arc::new(MemTarget::new(vec![0xA5; len]))).is_err());
        }
    }

    #[test]
    fn nothing_changes_without_a_write() {
        let built = mixed();
        let (mem, w) = writer(built.bytes.clone());
        w.flush().unwrap();
        assert_eq!(mem.snapshot(), built.bytes);
    }
}

/// Images made by other tools, written through [`UdifWriter`] and left for
/// their checkers (`tools/y4/f6-check.sh`). Ignored: it needs
/// `Y4_F6_IMAGES` (the folder of `t-*.dmg`) and `Y4_F6_OUT`.
#[cfg(test)]
#[allow(clippy::print_stderr)]
mod outside {
    use super::*;
    use atlas_fs_core::io::file::FileTarget;
    use std::path::PathBuf;

    #[test]
    #[ignore = "needs images made by fstool"]
    fn outside_images() {
        let from = PathBuf::from(std::env::var("Y4_F6_IMAGES").unwrap());
        let out = PathBuf::from(std::env::var("Y4_F6_OUT").unwrap());
        std::fs::create_dir_all(&out).unwrap();
        for entry in std::fs::read_dir(&from).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".dmg") || !name.starts_with("t-") || name.contains("UDRW") {
                continue;
            }
            let copy = out.join(name.replacen("t-", "w-", 1));
            std::fs::copy(&path, &copy).unwrap();
            let before = std::fs::metadata(&copy).unwrap().len();
            let target: Arc<dyn BlockTarget> = Arc::new(FileTarget::open(&copy).unwrap());
            let writer = match UdifWriter::new(target) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("{name}: refused: {e}");
                    continue;
                }
            };
            let len = writer.len();
            let mut want = vec![0u8; usize::try_from(len).unwrap()];
            writer.read_at(0, &mut want).unwrap();
            // A spread of edits: small, across chunks, big, zeroing, in the
            // empty parts, and several commits.
            let mut seed = 0x9E37_79B9u32;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed
            };
            for round in 0..6 {
                for _ in 0..40 {
                    let at = u64::from(next()) % (len - 9000);
                    let n = 1 + (next() % 8000) as usize;
                    let data: Vec<u8> = (0..n).map(|_| (next() >> 7) as u8).collect();
                    writer.write_at(at, &data).unwrap();
                    want[usize::try_from(at).unwrap()..][..n].copy_from_slice(&data);
                }
                if round == 2 {
                    let at = 1 << 20;
                    let data = vec![0u8; 3 << 20];
                    writer.write_at(at, &data).unwrap();
                    want[at as usize..][..data.len()].copy_from_slice(&data);
                }
                if round == 3 {
                    let at = 2 << 20;
                    let data: Vec<u8> = (0..5 << 20).map(|i| (i / 3) as u8).collect();
                    writer.write_at(at, &data).unwrap();
                    want[at as usize..][..data.len()].copy_from_slice(&data);
                }
                writer.flush().unwrap();
            }
            std::fs::write(out.join(format!("{name}.expect.raw")), &want).unwrap();
            eprintln!(
                "{name}: {} -> {} bytes, method {}",
                before,
                std::fs::metadata(&copy).unwrap().len(),
                writer.facts().method
            );
        }
    }
}
