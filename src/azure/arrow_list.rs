// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//! Minimal, zero-dependency Apache Arrow IPC Stream reader for Azure Blob Storage
//! `2026-06-06` `List Blobs` responses (`Accept: application/vnd.apache.arrow.stream`).
//!
//! Only decodes uncompressed, little-endian flat Arrow IPC streams matching the Azure
//! `List Blobs` schema (`Name`, `Last-Modified`, `Content-Length`, `Etag`, `ResourceType`,
//! and schema metadata `NextMarker` / `NumberOfRecords`). Any unsupported schema feature
//! (nested/dictionary/compressed columns) returns `Err`, allowing the caller to fall back
//! cleanly to XML listing.

use crate::{ListResult, ObjectMeta, Path};
use chrono::{DateTime, Utc};

pub(crate) const ARROW_STREAM_MIME: &str = "application/vnd.apache.arrow.stream";
pub(crate) const ARROW_LIST_VERSION: &str = "2026-06-06";

const IPC_CONTINUATION: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

// Arrow FlatBuffers MessageHeader union discriminants (Message.fbs).
const MSG_HEADER_SCHEMA: u8 = 1;
const MSG_HEADER_RECORD_BATCH: u8 = 3;

// Arrow FlatBuffers Type union discriminants (Schema.fbs).
const TYPE_NULL: u8 = 1;
const TYPE_INT: u8 = 2;
const TYPE_FLOATING_POINT: u8 = 3;
const TYPE_BINARY: u8 = 4;
const TYPE_UTF8: u8 = 5;
const TYPE_BOOL: u8 = 6;
const TYPE_DECIMAL: u8 = 7;
const TYPE_DATE: u8 = 8;
const TYPE_TIME: u8 = 9;
const TYPE_TIMESTAMP: u8 = 10;
const TYPE_INTERVAL: u8 = 11;
const TYPE_FIXED_SIZE_BINARY: u8 = 15;
const TYPE_DURATION: u8 = 18;
const TYPE_LARGE_BINARY: u8 = 19;
const TYPE_LARGE_UTF8: u8 = 20;

#[derive(Debug, thiserror::Error)]
#[error("invalid Azure Arrow List Blobs IPC stream: {0}")]
pub(crate) struct ArrowListError(String);

fn err(msg: impl Into<String>) -> ArrowListError {
    ArrowListError(msg.into())
}

#[derive(Clone, Copy)]
enum ColKind {
    Utf8,
    LargeUtf8,
    UInt64,
    Timestamp(i16), // 0=Sec, 1=Ms, 2=Us, 3=Ns
    Ignored { buffers: usize },
}

impl ColKind {
    fn buffer_count(self) -> usize {
        match self {
            Self::Utf8 | Self::LargeUtf8 => 3,
            Self::UInt64 | Self::Timestamp(_) => 2,
            Self::Ignored { buffers } => buffers,
        }
    }
}

struct ParsedSchema {
    cols: Vec<ColKind>,
    name_col: usize,
    size_col: usize,
    last_modified_col: usize,
    etag_col: Option<usize>,
    resource_type_col: Option<usize>,
    next_marker: Option<String>,
    expected_records: Option<usize>,
}

/// Parses an Azure `2026-06-06` `application/vnd.apache.arrow.stream` `List Blobs`
/// payload into a [`ListResult`] and optional `NextMarker`.
pub(crate) fn parse_arrow_list_blobs(
    bytes: &[u8],
    prefix: Option<&str>,
    offset: Option<&str>,
) -> std::result::Result<(ListResult, Option<String>), ArrowListError> {
    let mut pos = 0usize;
    let mut schema: Option<ParsedSchema> = None;
    let mut objects = Vec::new();
    let mut total_rows = 0usize;
    let mut first_blob_seen = false;
    let prefix_len = prefix.unwrap_or_default().len();

    while pos < bytes.len() {
        let rem = bytes.len() - pos;
        if rem < 8 {
            return Err(err("truncated IPC message prefix"));
        }
        if bytes[pos..pos + 4] != IPC_CONTINUATION {
            return Err(err("missing Arrow IPC continuation token"));
        }
        let meta_len_i32 = read_i32(bytes, pos + 4)?;
        pos += 8;

        if meta_len_i32 == 0 {
            if pos != bytes.len() {
                return Err(err("trailing bytes after Arrow IPC EOS marker"));
            }
            break;
        }
        if meta_len_i32 < 0 {
            return Err(err("negative IPC metadata length"));
        }
        let meta_len = meta_len_i32 as usize;
        let meta_end = pos
            .checked_add(meta_len)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| err("IPC metadata exceeds payload"))?;
        let meta = &bytes[pos..meta_end];
        pos = meta_end;

        let msg = FbTable::root(meta)?;
        let header_type = msg.field_u8(1)?.unwrap_or(0);
        let body_len_i64 = msg.field_i64(3)?.unwrap_or(0);
        if body_len_i64 < 0 {
            return Err(err("negative IPC bodyLength"));
        }
        let body_len = usize::try_from(body_len_i64).map_err(|_| err("IPC bodyLength overflow"))?;
        let body_end = pos
            .checked_add(body_len)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| err("IPC body exceeds payload"))?;
        let body = &bytes[pos..body_end];
        pos = body_end;

        match header_type {
            MSG_HEADER_SCHEMA => {
                if schema.is_some() {
                    return Err(err("duplicate Schema message in IPC stream"));
                }
                let schema_tbl = msg
                    .field_table(2)?
                    .ok_or_else(|| err("missing Schema header table"))?;
                let parsed = parse_schema(schema_tbl)?;
                if let Some(n) = parsed.expected_records {
                    objects.reserve(n.min(50_000));
                }
                schema = Some(parsed);
            }
            MSG_HEADER_RECORD_BATCH => {
                let sch = schema
                    .as_ref()
                    .ok_or_else(|| err("RecordBatch before Schema message"))?;
                let batch_tbl = msg
                    .field_table(2)?
                    .ok_or_else(|| err("missing RecordBatch header table"))?;
                let batch_rows = decode_record_batch(
                    batch_tbl,
                    body,
                    sch,
                    prefix_len,
                    offset,
                    &mut first_blob_seen,
                    &mut objects,
                )?;
                total_rows = total_rows
                    .checked_add(batch_rows)
                    .ok_or_else(|| err("row count overflow"))?;
            }
            other => {
                return Err(err(format!("unsupported IPC MessageHeader type {other}")));
            }
        }
    }

    let sch = schema.ok_or_else(|| err("empty Arrow IPC stream (missing Schema)"))?;
    if let Some(expected) = sch.expected_records
        && total_rows != expected
    {
        return Err(err(format!(
            "record count mismatch: metadata={expected}, decoded={total_rows}"
        )));
    }

    Ok((
        ListResult {
            common_prefixes: Vec::new(),
            objects,
            extensions: Default::default(),
        },
        sch.next_marker.filter(|s| !s.is_empty()),
    ))
}

fn parse_schema(tbl: FbTable<'_>) -> std::result::Result<ParsedSchema, ArrowListError> {
    let endianness = tbl.field_i16(0)?.unwrap_or(0);
    if endianness != 0 {
        return Err(err("big-endian Arrow IPC streams are not supported"));
    }

    let fields = tbl
        .field_vec(1)?
        .ok_or_else(|| err("Schema missing fields vector"))?;
    let mut cols = Vec::with_capacity(fields.len());
    let mut name_col = None;
    let mut size_col = None;
    let mut last_modified_col = None;
    let mut etag_col = None;
    let mut resource_type_col = None;

    for idx in 0..fields.len() {
        let field = fields.table_at(idx)?;
        let fname = field.field_str(0)?.unwrap_or_default();
        let type_type = field.field_u8(2)?.unwrap_or(0);
        // Reject dictionary-encoded or nested columns (children vector non-empty).
        if field.field_table(4)?.is_some() {
            return Err(err("dictionary-encoded Arrow columns are not supported"));
        }
        if let Some(children) = field.field_vec(5)?
            && children.len() > 0
        {
            return Err(err("nested Arrow columns are not supported"));
        }

        let kind = match type_type {
            TYPE_UTF8 => ColKind::Utf8,
            TYPE_LARGE_UTF8 => ColKind::LargeUtf8,
            TYPE_INT => {
                let int_tbl = field
                    .field_table(3)?
                    .ok_or_else(|| err("Int field missing type table"))?;
                let bit_width = int_tbl.field_i32(0)?.unwrap_or(0);
                let is_signed = int_tbl.field_bool(1)?.unwrap_or(false);
                if bit_width == 64 && !is_signed {
                    ColKind::UInt64
                } else {
                    ColKind::Ignored { buffers: 2 }
                }
            }
            TYPE_TIMESTAMP => {
                let ts_tbl = field
                    .field_table(3)?
                    .ok_or_else(|| err("Timestamp field missing type table"))?;
                let unit = ts_tbl.field_i16(0)?.unwrap_or(0);
                ColKind::Timestamp(unit)
            }
            TYPE_NULL => ColKind::Ignored { buffers: 1 },
            TYPE_FLOATING_POINT
            | TYPE_BOOL
            | TYPE_DECIMAL
            | TYPE_DATE
            | TYPE_TIME
            | TYPE_INTERVAL
            | TYPE_FIXED_SIZE_BINARY
            | TYPE_DURATION => ColKind::Ignored { buffers: 2 },
            TYPE_BINARY | TYPE_LARGE_BINARY => ColKind::Ignored { buffers: 3 },
            other => {
                return Err(err(format!("unsupported Arrow column type {other}")));
            }
        };

        match fname {
            "Name" => {
                if !matches!(kind, ColKind::Utf8 | ColKind::LargeUtf8) {
                    return Err(err("Name column must be Utf8/LargeUtf8"));
                }
                name_col = Some(idx);
            }
            "Content-Length" => {
                if !matches!(kind, ColKind::UInt64) {
                    return Err(err("Content-Length column must be UInt64"));
                }
                size_col = Some(idx);
            }
            "Last-Modified" => {
                if !matches!(kind, ColKind::Timestamp(_)) {
                    return Err(err("Last-Modified column must be Timestamp"));
                }
                last_modified_col = Some(idx);
            }
            "Etag" => {
                if !matches!(kind, ColKind::Utf8 | ColKind::LargeUtf8) {
                    return Err(err("Etag column must be Utf8/LargeUtf8"));
                }
                etag_col = Some(idx);
            }
            "ResourceType" => {
                if !matches!(kind, ColKind::Utf8 | ColKind::LargeUtf8) {
                    return Err(err("ResourceType column must be Utf8/LargeUtf8"));
                }
                resource_type_col = Some(idx);
            }
            _ => {}
        }
        cols.push(kind);
    }

    let mut next_marker = None;
    let mut expected_records = None;
    if let Some(meta_vec) = tbl.field_vec(2)? {
        for i in 0..meta_vec.len() {
            let kv = meta_vec.table_at(i)?;
            let k = kv.field_str(0)?.unwrap_or_default();
            let v = kv.field_str(1)?.unwrap_or_default();
            match k {
                "NextMarker" => next_marker = Some(v.to_string()),
                "NumberOfRecords" => {
                    let n = v
                        .parse::<usize>()
                        .map_err(|_| err("invalid NumberOfRecords metadata"))?;
                    expected_records = Some(n);
                }
                _ => {}
            }
        }
    }

    Ok(ParsedSchema {
        cols,
        name_col: name_col.ok_or_else(|| err("Schema missing Name column"))?,
        size_col: size_col.ok_or_else(|| err("Schema missing Content-Length column"))?,
        last_modified_col: last_modified_col
            .ok_or_else(|| err("Schema missing Last-Modified column"))?,
        etag_col,
        resource_type_col,
        next_marker,
        expected_records,
    })
}

fn decode_record_batch(
    batch: FbTable<'_>,
    body: &[u8],
    sch: &ParsedSchema,
    prefix_len: usize,
    offset: Option<&str>,
    first_blob_seen: &mut bool,
    objects: &mut Vec<ObjectMeta>,
) -> std::result::Result<usize, ArrowListError> {
    if batch.field_table(3)?.is_some() {
        return Err(err("compressed Arrow IPC RecordBatches are not supported"));
    }

    let len_i64 = batch.field_i64(0)?.unwrap_or(0);
    if len_i64 < 0 {
        return Err(err("negative RecordBatch length"));
    }
    let num_rows = usize::try_from(len_i64).map_err(|_| err("RecordBatch length overflow"))?;
    if num_rows == 0 {
        return Ok(0);
    }

    let nodes = batch
        .field_vec(1)?
        .ok_or_else(|| err("RecordBatch missing nodes"))?;
    let buffers = batch
        .field_vec(2)?
        .ok_or_else(|| err("RecordBatch missing buffers"))?;

    if nodes.len() != sch.cols.len() {
        return Err(err("RecordBatch FieldNode count does not match Schema"));
    }

    // Map each schema column to its starting buffer index.
    let mut col_buf_start = Vec::with_capacity(sch.cols.len());
    let mut buf_cursor = 0usize;
    for (col_idx, kind) in sch.cols.iter().enumerate() {
        let (node_len, _null_count) = nodes.pair_i64_at(col_idx)?;
        if node_len != len_i64 {
            return Err(err("FieldNode length mismatch"));
        }
        col_buf_start.push(buf_cursor);
        buf_cursor += kind.buffer_count();
    }
    if buf_cursor != buffers.len() {
        return Err(err("RecordBatch buffer count does not match Schema"));
    }

    let get_buf = |idx: usize| -> std::result::Result<&[u8], ArrowListError> {
        let (off, len) = buffers.pair_i64_at(idx)?;
        if off < 0 || len < 0 {
            return Err(err("negative IPC buffer offset or length"));
        }
        let off = usize::try_from(off).map_err(|_| err("IPC buffer offset overflow"))?;
        let len = usize::try_from(len).map_err(|_| err("IPC buffer length overflow"))?;
        let end = off
            .checked_add(len)
            .filter(|&e| e <= body.len())
            .ok_or_else(|| err("IPC buffer out of bounds"))?;
        Ok(&body[off..end])
    };

    let name_view = StrCol::new(
        sch.cols[sch.name_col],
        col_buf_start[sch.name_col],
        num_rows,
        &get_buf,
    )?;
    let size_view = U64Col::new(col_buf_start[sch.size_col], num_rows, &get_buf)?;
    let lm_unit = match sch.cols[sch.last_modified_col] {
        ColKind::Timestamp(u) => u,
        _ => unreachable!(),
    };
    let lm_view = I64Col::new(col_buf_start[sch.last_modified_col], num_rows, &get_buf)?;
    let etag_view = sch
        .etag_col
        .map(|c| StrCol::new(sch.cols[c], col_buf_start[c], num_rows, &get_buf))
        .transpose()?;
    let res_view = sch
        .resource_type_col
        .map(|c| StrCol::new(sch.cols[c], col_buf_start[c], num_rows, &get_buf))
        .transpose()?;

    for row in 0..num_rows {
        let name = name_view
            .get(row)?
            .ok_or_else(|| err("null Name in Arrow List Blobs"))?;
        let size = size_view
            .get(row)
            .ok_or_else(|| err("null Content-Length in Arrow List Blobs"))?;
        let ts_raw = lm_view
            .get(row)
            .ok_or_else(|| err("null Last-Modified in Arrow List Blobs"))?;
        let last_modified = timestamp_to_utc(ts_raw, lm_unit)?;
        let e_tag = etag_view
            .as_ref()
            .map(|v| v.get(row))
            .transpose()?
            .flatten()
            .map(ToString::to_string);
        let is_dir =
            res_view.as_ref().map(|v| v.get(row)).transpose()?.flatten() == Some("directory");

        let skip_offset = if !*first_blob_seen {
            *first_blob_seen = true;
            offset.is_some_and(|off| name == off)
        } else {
            false
        };

        if !skip_offset && !is_dir && name.len() > prefix_len {
            let location = Path::parse(name).map_err(|e| err(e.to_string()))?;
            objects.push(ObjectMeta {
                location,
                last_modified,
                size,
                e_tag,
                version: None,
            });
        }
    }

    Ok(num_rows)
}

fn timestamp_to_utc(raw: i64, unit: i16) -> std::result::Result<DateTime<Utc>, ArrowListError> {
    let dt = match unit {
        0 => DateTime::<Utc>::from_timestamp(raw, 0),
        1 => DateTime::<Utc>::from_timestamp_millis(raw),
        2 => DateTime::<Utc>::from_timestamp_micros(raw),
        3 => Some(DateTime::<Utc>::from_timestamp_nanos(raw)),
        other => return Err(err(format!("unsupported Timestamp unit {other}"))),
    };
    dt.ok_or_else(|| err("out-of-range Arrow timestamp"))
}

fn is_valid_bit(validity: &[u8], row: usize) -> bool {
    if validity.is_empty() {
        return true;
    }
    let byte = validity[row >> 3];
    (byte & (1u8 << (row & 7))) != 0
}

fn check_validity_len(validity: &[u8], num_rows: usize) -> std::result::Result<(), ArrowListError> {
    if !validity.is_empty() && validity.len() < num_rows.div_ceil(8) {
        return Err(err("validity bitmap shorter than row count"));
    }
    Ok(())
}

struct StrCol<'a> {
    validity: &'a [u8],
    offsets: &'a [u8],
    data: &'a [u8],
    large: bool,
}

impl<'a> StrCol<'a> {
    fn new(
        kind: ColKind,
        buf_start: usize,
        num_rows: usize,
        get_buf: &impl Fn(usize) -> std::result::Result<&'a [u8], ArrowListError>,
    ) -> std::result::Result<Self, ArrowListError> {
        let large = matches!(kind, ColKind::LargeUtf8);
        let validity = get_buf(buf_start)?;
        let offsets = get_buf(buf_start + 1)?;
        let data = get_buf(buf_start + 2)?;
        check_validity_len(validity, num_rows)?;
        let off_width = if large { 8 } else { 4 };
        let need_off = (num_rows + 1)
            .checked_mul(off_width)
            .ok_or_else(|| err("offsets length overflow"))?;
        if offsets.len() < need_off {
            return Err(err("string offsets buffer too short"));
        }
        Ok(Self {
            validity,
            offsets,
            data,
            large,
        })
    }

    fn get(&self, row: usize) -> std::result::Result<Option<&'a str>, ArrowListError> {
        if !is_valid_bit(self.validity, row) {
            return Ok(None);
        }
        let (start, end) = if self.large {
            let s = read_i64(self.offsets, row * 8)?;
            let e = read_i64(self.offsets, (row + 1) * 8)?;
            (
                usize::try_from(s).map_err(|_| err("negative LargeUtf8 offset"))?,
                usize::try_from(e).map_err(|_| err("negative LargeUtf8 offset"))?,
            )
        } else {
            let s = read_i32(self.offsets, row * 4)?;
            let e = read_i32(self.offsets, (row + 1) * 4)?;
            (
                usize::try_from(s).map_err(|_| err("negative Utf8 offset"))?,
                usize::try_from(e).map_err(|_| err("negative Utf8 offset"))?,
            )
        };
        if start > end || end > self.data.len() {
            return Err(err("string offset out of data bounds"));
        }
        let s = std::str::from_utf8(&self.data[start..end])
            .map_err(|_| err("invalid UTF-8 in Arrow string column"))?;
        Ok(Some(s))
    }
}

struct U64Col<'a> {
    validity: &'a [u8],
    values: &'a [u8],
}

impl<'a> U64Col<'a> {
    fn new(
        buf_start: usize,
        num_rows: usize,
        get_buf: &impl Fn(usize) -> std::result::Result<&'a [u8], ArrowListError>,
    ) -> std::result::Result<Self, ArrowListError> {
        let validity = get_buf(buf_start)?;
        let values = get_buf(buf_start + 1)?;
        check_validity_len(validity, num_rows)?;
        if values.len() < num_rows.saturating_mul(8) {
            return Err(err("UInt64 values buffer too short"));
        }
        Ok(Self { validity, values })
    }

    fn get(&self, row: usize) -> Option<u64> {
        if !is_valid_bit(self.validity, row) {
            return None;
        }
        read_u64(self.values, row * 8).ok()
    }
}

struct I64Col<'a> {
    validity: &'a [u8],
    values: &'a [u8],
}

impl<'a> I64Col<'a> {
    fn new(
        buf_start: usize,
        num_rows: usize,
        get_buf: &impl Fn(usize) -> std::result::Result<&'a [u8], ArrowListError>,
    ) -> std::result::Result<Self, ArrowListError> {
        let validity = get_buf(buf_start)?;
        let values = get_buf(buf_start + 1)?;
        check_validity_len(validity, num_rows)?;
        if values.len() < num_rows.saturating_mul(8) {
            return Err(err("Int64 values buffer too short"));
        }
        Ok(Self { validity, values })
    }

    fn get(&self, row: usize) -> Option<i64> {
        if !is_valid_bit(self.validity, row) {
            return None;
        }
        read_i64(self.values, row * 8).ok()
    }
}

// --- Minimal bounds-checked FlatBuffers reader (little-endian) ---

#[derive(Clone, Copy)]
struct FbTable<'a> {
    buf: &'a [u8],
    pos: usize,
    vtable: usize,
    vtable_len: usize,
}

impl<'a> FbTable<'a> {
    fn root(buf: &'a [u8]) -> std::result::Result<Self, ArrowListError> {
        let root_off = read_u32(buf, 0)? as usize;
        Self::at(buf, root_off)
    }

    fn at(buf: &'a [u8], pos: usize) -> std::result::Result<Self, ArrowListError> {
        let vtable_rel = read_i32(buf, pos)?;
        let vtable = pos
            .checked_sub_signed(vtable_rel as isize)
            .ok_or_else(|| err("FlatBuffers vtable underflow"))?;
        let vtable_len = read_u16(buf, vtable)? as usize;
        if vtable_len < 4 || vtable.checked_add(vtable_len).is_none_or(|e| e > buf.len()) {
            return Err(err("FlatBuffers vtable out of bounds"));
        }
        Ok(Self {
            buf,
            pos,
            vtable,
            vtable_len,
        })
    }

    fn field_pos(&self, slot: usize) -> std::result::Result<Option<usize>, ArrowListError> {
        let entry = 4 + slot * 2;
        if entry + 2 > self.vtable_len {
            return Ok(None);
        }
        let rel = read_u16(self.buf, self.vtable + entry)? as usize;
        if rel == 0 {
            return Ok(None);
        }
        let abs = self
            .pos
            .checked_add(rel)
            .filter(|&p| p <= self.buf.len())
            .ok_or_else(|| err("FlatBuffers field out of bounds"))?;
        Ok(Some(abs))
    }

    fn field_u8(&self, slot: usize) -> std::result::Result<Option<u8>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        let b = *self
            .buf
            .get(p)
            .ok_or_else(|| err("FlatBuffers u8 out of bounds"))?;
        Ok(Some(b))
    }

    fn field_bool(&self, slot: usize) -> std::result::Result<Option<bool>, ArrowListError> {
        Ok(self.field_u8(slot)?.map(|b| b != 0))
    }

    fn field_i16(&self, slot: usize) -> std::result::Result<Option<i16>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        Ok(Some(read_i16(self.buf, p)?))
    }

    fn field_i32(&self, slot: usize) -> std::result::Result<Option<i32>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        Ok(Some(read_i32(self.buf, p)?))
    }

    fn field_i64(&self, slot: usize) -> std::result::Result<Option<i64>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        Ok(Some(read_i64(self.buf, p)?))
    }

    fn field_table(&self, slot: usize) -> std::result::Result<Option<Self>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        let rel = read_u32(self.buf, p)? as usize;
        let target = p
            .checked_add(rel)
            .ok_or_else(|| err("FlatBuffers table offset overflow"))?;
        Ok(Some(Self::at(self.buf, target)?))
    }

    fn field_str(&self, slot: usize) -> std::result::Result<Option<&'a str>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        let rel = read_u32(self.buf, p)? as usize;
        let vec_pos = p
            .checked_add(rel)
            .ok_or_else(|| err("FlatBuffers string offset overflow"))?;
        let len = read_u32(self.buf, vec_pos)? as usize;
        let start = vec_pos
            .checked_add(4)
            .ok_or_else(|| err("FlatBuffers string overflow"))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| err("FlatBuffers string out of bounds"))?;
        let s = std::str::from_utf8(&self.buf[start..end])
            .map_err(|_| err("FlatBuffers string is not valid UTF-8"))?;
        Ok(Some(s))
    }

    fn field_vec(&self, slot: usize) -> std::result::Result<Option<FbVec<'a>>, ArrowListError> {
        let Some(p) = self.field_pos(slot)? else {
            return Ok(None);
        };
        let rel = read_u32(self.buf, p)? as usize;
        let vec_pos = p
            .checked_add(rel)
            .ok_or_else(|| err("FlatBuffers vector offset overflow"))?;
        let len = read_u32(self.buf, vec_pos)? as usize;
        let data = vec_pos
            .checked_add(4)
            .filter(|&d| d <= self.buf.len())
            .ok_or_else(|| err("FlatBuffers vector out of bounds"))?;
        Ok(Some(FbVec {
            buf: self.buf,
            data,
            len,
        }))
    }
}

#[derive(Clone, Copy)]
struct FbVec<'a> {
    buf: &'a [u8],
    data: usize,
    len: usize,
}

impl<'a> FbVec<'a> {
    fn len(&self) -> usize {
        self.len
    }

    fn table_at(&self, idx: usize) -> std::result::Result<FbTable<'a>, ArrowListError> {
        if idx >= self.len {
            return Err(err("FlatBuffers vector index out of bounds"));
        }
        let elem_pos = self
            .data
            .checked_add(idx * 4)
            .ok_or_else(|| err("FlatBuffers table vec overflow"))?;
        let rel = read_u32(self.buf, elem_pos)? as usize;
        let target = elem_pos
            .checked_add(rel)
            .ok_or_else(|| err("FlatBuffers table vec target overflow"))?;
        FbTable::at(self.buf, target)
    }

    fn pair_i64_at(&self, idx: usize) -> std::result::Result<(i64, i64), ArrowListError> {
        if idx >= self.len {
            return Err(err("FlatBuffers struct vector index out of bounds"));
        }
        let elem_pos = self
            .data
            .checked_add(idx * 16)
            .ok_or_else(|| err("FlatBuffers struct vec overflow"))?;
        Ok((
            read_i64(self.buf, elem_pos)?,
            read_i64(self.buf, elem_pos + 8)?,
        ))
    }
}

fn read_u16(buf: &[u8], off: usize) -> std::result::Result<u16, ArrowListError> {
    let b: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or_else(|| err("unexpected EOF reading u16"))?
        .try_into()
        .unwrap();
    Ok(u16::from_le_bytes(b))
}

fn read_i16(buf: &[u8], off: usize) -> std::result::Result<i16, ArrowListError> {
    let b: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or_else(|| err("unexpected EOF reading i16"))?
        .try_into()
        .unwrap();
    Ok(i16::from_le_bytes(b))
}

fn read_u32(buf: &[u8], off: usize) -> std::result::Result<u32, ArrowListError> {
    let b: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| err("unexpected EOF reading u32"))?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(b))
}

fn read_i32(buf: &[u8], off: usize) -> std::result::Result<i32, ArrowListError> {
    let b: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| err("unexpected EOF reading i32"))?
        .try_into()
        .unwrap();
    Ok(i32::from_le_bytes(b))
}

fn read_u64(buf: &[u8], off: usize) -> std::result::Result<u64, ArrowListError> {
    let b: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| err("unexpected EOF reading u64"))?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(b))
}

fn read_i64(buf: &[u8], off: usize) -> std::result::Result<i64, ArrowListError> {
    let b: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| err("unexpected EOF reading i64"))?
        .try_into()
        .unwrap();
    Ok(i64::from_le_bytes(b))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;
    use base64::prelude::BASE64_STANDARD;

    // Real PyArrow-generated Arrow IPC stream matching Azure Blob 2026-06-06 List Blobs
    // schema (8 columns, 2 RecordBatches, 3 records: offset entry, directory stub, valid blob,
    // plus NextMarker="tok_page2" and NumberOfRecords="3").
    pub(crate) const PYARROW_LIST_BLOBS_B64: &str = concat!(
        "/////3gCAAAQAAAAAAAKAA4ABgAFAAgACgAAAAABBAAQAAAAAAAKAAwAAAAEAAgACgAAAHAAAAAE",
        "AAAAAgAAADgAAAAEAAAA2P///xAAAAAEAAAAAQAAADMAAAAPAAAATnVtYmVyT2ZSZWNvcmRzAAgA",
        "DAAEAAgACAAAABgAAAAEAAAACQAAAHRva19wYWdlMgAAAAoAAABOZXh0TWFya2VyAAAIAAAArAEA",
        "AFQBAAAEAQAA1AAAAKAAAAB0AAAANAAAAAQAAADY/v//AAABBBAAAAAcAAAABAAAAAAAAAALAAAA",
        "Q29udGVudC1NRDUAeP7//7D+//8AAAACEAAAACgAAAAEAAAAAAAAAA4AAABDb250ZW50LUxlbmd0",
        "aAAAAAAGAAgABAAGAAAAQAAAAED///8AAAEFEAAAABgAAAAEAAAAAAAAAAQAAABFdGFnAAAAANz+",
        "//9o////AAABBRAAAAAgAAAABAAAAAAAAAAMAAAAUmVzb3VyY2VUeXBlAAAAAAz///+Y////AAAB",
        "BRAAAAAcAAAABAAAAAAAAAAIAAAAQmxvYlR5cGUAAAAAOP///8T///8AAAEKEAAAACAAAAAEAAAA",
        "AAAAAA0AAABMYXN0LU1vZGlmaWVkAAAAtP///wQAAAADAAAAVVRDABAAFAAIAAYABwAMAAAAEAAQ",
        "AAAAAAABChAAAAAoAAAABAAAAAAAAAANAAAAQ3JlYXRpb24tVGltZQAAAAgACAAAAAQACAAAAAQA",
        "AAADAAAAVVRDABAAFAAIAAAABwAMAAAAEAAQAAAAAAAABRAAAAAcAAAABAAAAAAAAAAEAAAATmFt",
        "ZQAAAAAEAAQABAAAAP////8oAgAAFAAAAAAAAAAMABYABgAFAAgADAAMAAAAAAMEABgAAADgAAAA",
        "AAAAAAAACgAYAAwABAAIAAoAAABsAQAAEAAAAAIAAAAAAAAAAAAAABUAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAMAAAAAAAAABAAAAAAAAAAGAAAAAAAAAAoAAAAAAAAAAAAAAAAAAAAKAAAAAAA",
        "AAAQAAAAAAAAADgAAAAAAAAAAAAAAAAAAAA4AAAAAAAAABAAAAAAAAAASAAAAAAAAAAAAAAAAAAA",
        "AEgAAAAAAAAADAAAAAAAAABYAAAAAAAAABIAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAHAAAAAAAAAA",
        "DAAAAAAAAACAAAAAAAAAAA0AAAAAAAAAkAAAAAAAAAAAAAAAAAAAAJAAAAAAAAAADAAAAAAAAACg",
        "AAAAAAAAABAAAAAAAAAAsAAAAAAAAAAAAAAAAAAAALAAAAAAAAAAEAAAAAAAAADAAAAAAAAAAAEA",
        "AAAAAAAAyAAAAAAAAAAMAAAAAAAAANgAAAAAAAAAAgAAAAAAAAAAAAAACAAAAAIAAAAAAAAAAAAA",
        "AAAAAAACAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAACAAAA",
        "AAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAEAAAAA",
        "AAAAAAAAAA4AAAAYAAAAAAAAAGRpci9vZmZzZXQudHh0ZGlyL3N1YmRpcgC5VWkAAAAAALlVaQAA",
        "AAAAuVVpAAAAAAC5VWkAAAAAAAAAAAkAAAASAAAAAAAAAEJsb2NrQmxvYkJsb2NrQmxvYgAAAAAA",
        "AAAAAAAEAAAADQAAAAAAAABmaWxlZGlyZWN0b3J5AAAAAAAAAAgAAAAQAAAAAAAAACIweDhEQzAi",
        "IjB4OERDRCIKAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAgAAAAIAAAAAAAAAAQIAAAAAAAD/",
        "////KAIAABQAAAAAAAAADAAWAAYABQAIAAwADAAAAAADBAAYAAAAeAAAAAAAAAAAAAoAGAAMAAQA",
        "CAAKAAAAbAEAABAAAAABAAAAAAAAAAAAAAAVAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAA",
        "AAAAAAAIAAAAAAAAAA0AAAAAAAAAGAAAAAAAAAAAAAAAAAAAABgAAAAAAAAACAAAAAAAAAAgAAAA",
        "AAAAAAAAAAAAAAAAIAAAAAAAAAAIAAAAAAAAACgAAAAAAAAAAAAAAAAAAAAoAAAAAAAAAAgAAAAA",
        "AAAAMAAAAAAAAAAJAAAAAAAAAEAAAAAAAAAAAQAAAAAAAABIAAAAAAAAAAgAAAAAAAAAUAAAAAAA",
        "AAAAAAAAAAAAAFAAAAAAAAAAAAAAAAAAAABQAAAAAAAAAAgAAAAAAAAAWAAAAAAAAAAIAAAAAAAA",
        "AGAAAAAAAAAAAAAAAAAAAABgAAAAAAAAAAgAAAAAAAAAaAAAAAAAAAAAAAAAAAAAAGgAAAAAAAAA",
        "CAAAAAAAAABwAAAAAAAAAAIAAAAAAAAAAAAAAAgAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAA",
        "AAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAABAAAAAAAAAAEA",
        "AAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAANAAAAZGly",
        "L2EucGFycXVldAAAAMBhVmkAAAAAwGFWaQAAAAAAAAAACQAAAEJsb2NrQmxvYgAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAgAAAAiMHg4REMxIgAQAAAAAAAAAAAAAAIAAACquwAAAAAAAP////8A",
        "AAAA",
    );

    #[test]
    fn test_parse_pyarrow_list_blobs_fixture() {
        let raw = BASE64_STANDARD.decode(PYARROW_LIST_BLOBS_B64).unwrap();

        // Both with trailing 8-byte EOS marker and clean EOF right before EOS marker succeed.
        for slice in [&raw[..], &raw[..raw.len() - 8]] {
            let (res, token) =
                parse_arrow_list_blobs(slice, Some("dir/"), Some("dir/offset.txt")).unwrap();
            assert_eq!(token.as_deref(), Some("tok_page2"));
            assert!(res.common_prefixes.is_empty());
            assert_eq!(res.objects.len(), 1);
            assert_eq!(res.objects[0].location, Path::from("dir/a.parquet"));
            assert_eq!(res.objects[0].size, 4096);
            assert_eq!(res.objects[0].e_tag.as_deref(), Some("\"0x8DC1\""));
            assert_eq!(
                res.objects[0].last_modified,
                DateTime::<Utc>::from_timestamp(1_767_268_800, 0).unwrap()
            );
        }

        // Without offset, both non-directory blobs are returned (directory stub still filtered).
        let (all, _) = parse_arrow_list_blobs(&raw, Some("dir/"), None).unwrap();
        assert_eq!(all.objects.len(), 2);
        assert_eq!(all.objects[0].location, Path::from("dir/offset.txt"));
        assert_eq!(all.objects[1].location, Path::from("dir/a.parquet"));

        // Partial trailing prefix (1..8 bytes) and trailing garbage must be rejected.
        for n in 1..8 {
            assert!(
                parse_arrow_list_blobs(&raw[..raw.len() - 8 + n], None, None).is_err(),
                "expected err for {n} trailing prefix bytes"
            );
        }
        let mut with_extra = raw.clone();
        with_extra.extend_from_slice(b"extra");
        assert!(parse_arrow_list_blobs(&with_extra, None, None).is_err());
    }
}
