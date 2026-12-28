//! Minimal MessagePack value parser that preserves the map/array distinction.
//!
//! `rmp-serde` derives accept structs encoded either as named maps or as
//! positional sequences. The node protocol requires named maps for every
//! schema-defined structure, so messages are parsed once into this raw tree to
//! validate wire shapes before serde decoding. Unknown map fields are kept in
//! the tree without imposing a shape and are skipped during shape validation.

use rmp::Marker;

/// Maximum nesting depth accepted while parsing a raw node message payload.
const MAX_NESTING_DEPTH: usize = 64;

/// Raw MessagePack value kinds preserved for shape validation.
///
/// Scalar payload values are consumed without retaining their contents because
/// typed field decoding is performed by serde after shape validation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RawValue {
    /// MessagePack `nil`.
    Nil,
    /// MessagePack boolean.
    Bool,
    /// Signed or unsigned MessagePack integer.
    Integer(i128),
    /// MessagePack 32-bit or 64-bit float.
    Float,
    /// MessagePack UTF-8 string.
    Str(String),
    /// MessagePack binary value.
    Binary,
    /// MessagePack array with element order preserved.
    Array(Vec<RawValue>),
    /// MessagePack map with key/value entries preserved in wire order.
    Map(Vec<(RawValue, RawValue)>),
    /// MessagePack extension value.
    Ext,
}

/// Failures while parsing raw MessagePack bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawParseError {
    /// The payload is not one valid MessagePack value.
    Malformed(&'static str),
    /// Bytes remained after the first MessagePack value.
    TrailingBytes { remaining: usize },
}

/// Parses exactly one MessagePack value from `bytes`.
pub(crate) fn parse_exact(bytes: &[u8]) -> Result<RawValue, RawParseError> {
    let mut reader = Reader {
        input: bytes,
        position: 0,
    };
    let value = reader.read_value(0)?;
    if reader.position != bytes.len() {
        return Err(RawParseError::TrailingBytes {
            remaining: bytes.len() - reader.position,
        });
    }
    Ok(value)
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    fn read_u8(&mut self) -> Result<u8, RawParseError> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(RawParseError::Malformed("truncated MessagePack value"))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], RawParseError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(RawParseError::Malformed("MessagePack length overflow"))?;
        let slice = self
            .input
            .get(self.position..end)
            .ok_or(RawParseError::Malformed("truncated MessagePack value"))?;
        self.position = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16, RawParseError> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, RawParseError> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_value(&mut self, depth: usize) -> Result<RawValue, RawParseError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(RawParseError::Malformed(
                "MessagePack nesting depth exceeded",
            ));
        }
        let marker = Marker::from_u8(self.read_u8()?);
        match marker {
            Marker::Null => Ok(RawValue::Nil),
            Marker::True | Marker::False => Ok(RawValue::Bool),
            Marker::FixPos(value) => Ok(RawValue::Integer(i128::from(value))),
            Marker::FixNeg(value) => Ok(RawValue::Integer(i128::from(value))),
            Marker::U8 => Ok(RawValue::Integer(i128::from(self.read_u8()?))),
            Marker::I8 => Ok(RawValue::Integer(i128::from(self.read_exact(1)?[0] as i8))),
            Marker::U16 => Ok(RawValue::Integer(i128::from(self.read_u16()?))),
            Marker::I16 => {
                let bytes = self.read_exact(2)?;
                Ok(RawValue::Integer(i128::from(i16::from_be_bytes([
                    bytes[0], bytes[1],
                ]))))
            }
            Marker::U32 => Ok(RawValue::Integer(i128::from(self.read_u32()?))),
            Marker::I32 => {
                let bytes = self.read_exact(4)?;
                Ok(RawValue::Integer(i128::from(i32::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ]))))
            }
            Marker::F32 => {
                self.read_exact(4)?;
                Ok(RawValue::Float)
            }
            Marker::U64 => {
                let bytes = self.read_exact(8)?;
                Ok(RawValue::Integer(i128::from(u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))))
            }
            Marker::I64 => {
                let bytes = self.read_exact(8)?;
                Ok(RawValue::Integer(i128::from(i64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))))
            }
            Marker::F64 => {
                self.read_exact(8)?;
                Ok(RawValue::Float)
            }
            Marker::Reserved => Err(RawParseError::Malformed("reserved MessagePack marker")),
            Marker::FixStr(length) => self.read_string(u32::from(length)),
            Marker::Str8 => {
                let length = u32::from(self.read_u8()?);
                self.read_string(length)
            }
            Marker::Str16 => {
                let length = u32::from(self.read_u16()?);
                self.read_string(length)
            }
            Marker::Str32 => {
                let length = self.read_u32()?;
                self.read_string(length)
            }
            Marker::Bin8 => {
                let length = u32::from(self.read_u8()?);
                self.read_binary(length)?;
                Ok(RawValue::Binary)
            }
            Marker::Bin16 => {
                let length = u32::from(self.read_u16()?);
                self.read_binary(length)?;
                Ok(RawValue::Binary)
            }
            Marker::Bin32 => {
                let length = self.read_u32()?;
                self.read_binary(length)?;
                Ok(RawValue::Binary)
            }
            Marker::FixArray(length) => self.read_array(u32::from(length), depth),
            Marker::Array16 => {
                let length = u32::from(self.read_u16()?);
                self.read_array(length, depth)
            }
            Marker::Array32 => {
                let length = self.read_u32()?;
                self.read_array(length, depth)
            }
            Marker::FixMap(length) => self.read_map(u32::from(length), depth),
            Marker::Map16 => {
                let length = u32::from(self.read_u16()?);
                self.read_map(length, depth)
            }
            Marker::Map32 => {
                let length = self.read_u32()?;
                self.read_map(length, depth)
            }
            Marker::FixExt1 => self.read_ext(1),
            Marker::FixExt2 => self.read_ext(2),
            Marker::FixExt4 => self.read_ext(4),
            Marker::FixExt8 => self.read_ext(8),
            Marker::FixExt16 => self.read_ext(16),
            Marker::Ext8 => {
                let length = u32::from(self.read_u8()?);
                self.read_ext(length)
            }
            Marker::Ext16 => {
                let length = u32::from(self.read_u16()?);
                self.read_ext(length)
            }
            Marker::Ext32 => {
                let length = self.read_u32()?;
                self.read_ext(length)
            }
        }
    }

    fn read_string(&mut self, length: u32) -> Result<RawValue, RawParseError> {
        let length = length as usize;
        if length > self.remaining() {
            return Err(RawParseError::Malformed("truncated MessagePack string"));
        }
        let bytes = self.read_exact(length)?;
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| RawParseError::Malformed("MessagePack string is not valid UTF-8"))?;
        Ok(RawValue::Str(text))
    }

    fn read_binary(&mut self, length: u32) -> Result<(), RawParseError> {
        let length = length as usize;
        if length > self.remaining() {
            return Err(RawParseError::Malformed(
                "truncated MessagePack binary value",
            ));
        }
        self.read_exact(length)?;
        Ok(())
    }

    fn read_array(&mut self, length: u32, depth: usize) -> Result<RawValue, RawParseError> {
        let length = length as usize;
        if length > self.remaining() {
            return Err(RawParseError::Malformed(
                "MessagePack array length exceeds input",
            ));
        }
        // Grow only with elements that were actually parsed successfully.
        // Reserving the declared length here would let nested truncated
        // containers reserve the same remaining input budget repeatedly.
        let mut values = Vec::new();
        for _ in 0..length {
            let value = self.read_value(depth + 1)?;
            values.push(value);
        }
        Ok(RawValue::Array(values))
    }

    fn read_map(&mut self, length: u32, depth: usize) -> Result<RawValue, RawParseError> {
        let length = length as usize;
        let minimum_bytes = length
            .checked_mul(2)
            .ok_or(RawParseError::Malformed("MessagePack map length overflow"))?;
        if minimum_bytes > self.remaining() {
            return Err(RawParseError::Malformed(
                "MessagePack map length exceeds input",
            ));
        }
        // Reserve nothing up front; capacity follows parsed key/value pairs.
        let mut entries = Vec::new();
        for _ in 0..length {
            let key = self.read_value(depth + 1)?;
            let value = self.read_value(depth + 1)?;
            entries.push((key, value));
        }
        Ok(RawValue::Map(entries))
    }

    fn read_ext(&mut self, data_length: u32) -> Result<RawValue, RawParseError> {
        let total = (data_length as usize)
            .checked_add(1)
            .ok_or(RawParseError::Malformed("MessagePack ext length overflow"))?;
        if total > self.remaining() {
            return Err(RawParseError::Malformed("truncated MessagePack ext value"));
        }
        self.read_exact(total)?;
        Ok(RawValue::Ext)
    }
}

#[cfg(test)]
mod tests {
    use super::{RawValue, parse_exact};

    #[test]
    fn raw_integer_preserves_negative_fixint_sign() {
        for (byte, expected) in [(0xffu8, -1i128), (0xe0, -32), (0x00, 0), (0x7f, 127)] {
            let value = parse_exact(&[byte]).expect("parse integer");
            assert_eq!(value, RawValue::Integer(expected));
        }
    }
}
