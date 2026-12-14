// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the UDIF writer: an image of any shape, then a run of writes and
//! saves the input itself decides. Afterwards the file must still open for
//! reading and show every write.
//!
//! Input: 48 bytes of script (eight writes of six bytes each), then the image file.

#![no_main]

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_dmg::udif::{UdifSource, UdifWriter};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};
use libfuzzer_sys::fuzz_target;

/// The most decoded bytes a fuzzed image may claim, so a save stays cheap.
const MAX_DISK: u64 = 8 << 20;

/// Bytes of script before the image.
const SCRIPT: usize = 48;

fuzz_target!(|input: &[u8]| {
    let (script, data) = input.split_at(SCRIPT.min(input.len()));
    let mem = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(writer) = UdifWriter::new(mem.clone()) else {
        return;
    };
    let len = writer.len();
    if len == 0 || len > MAX_DISK {
        return;
    }
    let mut model: BTreeMap<u64, u8> = BTreeMap::new();
    let mut saved = true;
    for t in script.chunks_exact(6) {
        let at = (u64::from(u16::from_be_bytes([t[0], t[1]])) * 131 + u64::from(t[2])) % len;
        let n = (usize::from(u16::from_be_bytes([t[3], t[4]])) % 5000).min((len - at) as usize);
        let fill = t[5] | 1;
        if n == 0 {
            // A zero-length "write" is a save.
            saved = writer.flush().is_ok();
            if !saved {
                return;
            }
            continue;
        }
        if writer.write_at(at, &vec![fill; n]).is_err() {
            return;
        }
        saved = false;
        for i in 0..n as u64 {
            model.insert(at + i, fill);
        }
    }
    if !saved && writer.flush().is_err() {
        return;
    }
    let fresh = UdifSource::new(Arc::new(MemSource::new(mem.snapshot())))
        .expect("a written image opens again");
    let mut one = [0u8; 1];
    for (at, want) in model.iter().step_by(5) {
        fresh.read_at(*at, &mut one).expect("a written byte reads");
        assert_eq!(one[0], *want, "byte {at}");
    }
});
