//! Shared test helpers: synthetic `.mmdb` database builder and `.tar.gz` archive builder.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::str::FromStr;

use flate2::Compression;
use flate2::write::GzEncoder;
use ipnet::IpNet;
use serde_json::{Map, Value};

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// Builds a valid synthetic MaxMind `.mmdb` binary database from JSON entry definitions
/// (identical structure to the Go twin's `mmdb_test_helper_test.go`).
pub fn build_synthetic_mmdb(
    database_type: &str,
    db_languages: &[String],
    entries: &BTreeMap<String, Value>,
) -> Vec<u8> {
    let mut nodes: Vec<[i64; 2]> = vec![[0, 0]];
    let mut data: Vec<u8> = Vec::new();

    for (cidr, record) in entries {
        let net = IpNet::from_str(cidr).expect("valid CIDR in test fixture");
        let (ip_bytes, bits): ([u8; 16], usize) = match net.addr() {
            IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[12..16].copy_from_slice(&v4.octets());
                (bytes, usize::from(net.prefix_len()) + 96)
            }
            IpAddr::V6(v6) => (v6.octets(), usize::from(net.prefix_len())),
        };

        let mut node = 0usize;
        for i in 0..bits {
            let bit = usize::from((ip_bytes[i / 8] >> (7 - (i % 8))) & 1);
            let child = nodes[node][bit];
            if i == bits - 1 {
                assert_eq!(child, 0, "overlapping synthetic subnet {cidr}");
                nodes[node][bit] = -(data.len() as i64) - 1;
                append_mmdb_value(&mut data, record);
                break;
            }
            assert!(child >= 0, "overlapping synthetic subnet {cidr}");
            if child == 0 {
                let next_idx = nodes.len() as i64;
                nodes[node][bit] = next_idx;
                nodes.push([0, 0]);
                node = next_idx as usize;
            } else {
                node = child as usize;
            }
        }
    }

    let node_count = nodes.len() as u64;
    let mut db = Vec::new();
    for pair in &nodes {
        for &raw_val in pair {
            let encoded: u64 = if raw_val < 0 {
                node_count + 16 + ((-raw_val - 1) as u64)
            } else if raw_val == 0 {
                node_count
            } else {
                raw_val as u64
            };
            db.push(((encoded >> 16) & 0xff) as u8);
            db.push(((encoded >> 8) & 0xff) as u8);
            db.push((encoded & 0xff) as u8);
        }
    }
    db.extend_from_slice(&[0u8; 16]);
    db.extend_from_slice(&data);
    db.extend_from_slice(METADATA_MARKER);

    let mut meta = Map::new();
    meta.insert("binary_format_major_version".to_owned(), typed_uint("uint16", 2));
    meta.insert("binary_format_minor_version".to_owned(), typed_uint("uint16", 0));
    meta.insert("build_epoch".to_owned(), typed_uint("uint64", 1_700_000_000));
    meta.insert(
        "database_type".to_owned(),
        Value::String(database_type.to_owned()),
    );
    let mut desc = Map::new();
    desc.insert(
        "en".to_owned(),
        Value::String("Synthetic documentation-range test database".to_owned()),
    );
    meta.insert("description".to_owned(), Value::Object(desc));
    meta.insert("ip_version".to_owned(), typed_uint("uint16", 6));
    meta.insert(
        "languages".to_owned(),
        Value::Array(db_languages.iter().map(|l| Value::String(l.clone())).collect()),
    );
    meta.insert("node_count".to_owned(), typed_uint("uint32", node_count));
    meta.insert("record_size".to_owned(), typed_uint("uint16", 24));

    append_mmdb_value(&mut db, &Value::Object(meta));
    db
}

fn typed_uint(kind: &str, value: u64) -> Value {
    let mut map = Map::new();
    map.insert("__type".to_owned(), Value::String(kind.to_owned()));
    map.insert("value".to_owned(), Value::from(value));
    Value::Object(map)
}

fn append_mmdb_value(dst: &mut Vec<u8>, value: &Value) {
    match value {
        Value::String(s) => {
            append_mmdb_control(dst, 2, s.len());
            dst.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            append_mmdb_control(dst, 11, items.len());
            for item in items {
                append_mmdb_value(dst, item);
            }
        }
        Value::Object(map) => {
            if let Some(Value::String(kind)) = map.get("__type") {
                let raw_val = map.get("value").expect("typed MMDB value");
                match kind.as_str() {
                    "double" => {
                        let f = raw_val.as_f64().expect("double value");
                        append_mmdb_control(dst, 3, 8);
                        dst.extend_from_slice(&f.to_bits().to_be_bytes());
                    }
                    "uint16" => {
                        let n = raw_val.as_u64().expect("uint16 value");
                        append_mmdb_uint(dst, 5, n);
                    }
                    "uint32" => {
                        let n = raw_val.as_u64().expect("uint32 value");
                        append_mmdb_uint(dst, 6, n);
                    }
                    "uint64" => {
                        let n = raw_val.as_u64().expect("uint64 value");
                        append_mmdb_uint(dst, 9, n);
                    }
                    other => panic!("unknown synthetic MMDB type {other}"),
                }
                return;
            }
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            append_mmdb_control(dst, 7, sorted.len());
            for (k, v) in sorted {
                append_mmdb_value(dst, &Value::String(k.clone()));
                append_mmdb_value(dst, v);
            }
        }
        other => panic!("unexpected synthetic MMDB value: {other:?}"),
    }
}

fn append_mmdb_control(dst: &mut Vec<u8>, kind: u8, size: usize) {
    let first = if kind > 7 { 0 } else { kind << 5 };
    let mut size_byte = size.min(29) as u8;
    if size >= 285 {
        size_byte = 30;
    }
    dst.push(first | size_byte);
    if kind > 7 {
        dst.push(kind - 7);
    }
    if size >= 285 {
        let extra = (size - 285) as u16;
        dst.extend_from_slice(&extra.to_be_bytes());
    } else if size >= 29 {
        dst.push((size - 29) as u8);
    }
}

fn append_mmdb_uint(dst: &mut Vec<u8>, kind: u8, n: u64) {
    let bytes = n.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    append_mmdb_control(dst, kind, bytes.len() - start);
    dst.extend_from_slice(&bytes[start..]);
}

/// Builds a `.tar.gz` archive containing the given `(path, bytes)` regular files.
pub fn build_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for &(name, contents) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, name, contents)
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar archive");
    }
    gzip_bytes(&tar_buf)
}

/// Gzip-compresses arbitrary bytes.
pub fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).expect("write gzip");
    encoder.finish().expect("finish gzip")
}
