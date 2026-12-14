# Changelog

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.
- New: `udif::UdifWriter`: writes compressed (zlib, bzip2, LZFSE, LZMA) and CRC-32-checksummed images by appending and writing the trailer last; `udif::is_udif` (also true for an image whose last save was cut off); CRC-32 with in-place updates (`crc`).
- New: `udif::UdifTarget`: a writable target for raw, checksum-free UDIF images (the property list and trailer are never written).

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas.
