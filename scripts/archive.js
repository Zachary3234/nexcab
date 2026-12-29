"use strict";

// Developer tooling only. Readers return an ordered list, never a map or a
// filesystem tree. Verification must see duplicate names and special entries.
const zlib = require("node:zlib");
const crc32 = require("buffer-crc32");
const { Zip, ZipDeflate } = require("fflate");
const { Header, Parser } = require("tar");
const yauzl = require("yauzl");

const TAR_TYPES = { file: "File", directory: "Directory", symlink: "SymbolicLink" };
const TAR_FLAGS = { File: "0", Directory: "5", SymbolicLink: "2" };
const TAR_MTIME = new Date("2025-01-01T00:00:00Z");
const USTAR = Buffer.from("ustar\0" + "00");
const ZIP_DESCRIPTOR_FLAG = 0x08;
const ZIP_UTF8_FLAG = 0x800;
const ZIP_LOCAL_HEADER = Buffer.from("PK\x03\x04");
const ZIP_DESCRIPTOR = Buffer.from("PK\x07\x08");

function writeTarGz(entries) {
  const parts = [];
  for (const { name, mode, type = "file", data = Buffer.alloc(0), linkname } of entries) {
    // The self-contained upgrade reader uses the short ustar name field.
    if (!Object.hasOwn(TAR_TYPES, type) || Buffer.byteLength(name) > 100) {
      throw new Error("unsupported ustar entry: " + name);
    }
    const header = new Header({
      path: name, type: TAR_TYPES[type], linkpath: linkname, mode, size: data.length,
      mtime: TAR_MTIME, uid: 0, gid: 0, uname: "nexcab", gname: "nexcab",
    });
    const block = Buffer.alloc(512);
    if (header.encode(block)) throw new Error("entry requires a PAX header: " + name);
    parts.push(block, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(parts), { level: 9 });
}

// Our offline reader uses only short ustar names and octal fields. Confirm
// that tar's decoded entry is also visible at the same offset to that reader.
function matchesDistributionHeader(block, entry) {
  const field = (start, length) => block.toString("utf8", start, start + length).split("\0", 1)[0];
  const octal = (start, length) => {
    const match = /^ *([0-7]+) *$/.exec(field(start, length));
    return match ? Number.parseInt(match[1], 8) : NaN;
  };
  const mode = octal(100, 8);
  const name = field(0, 100);
  return block.length === 512 && block.subarray(257, 265).equals(USTAR) &&
    !block.subarray(345, 500).some(Boolean) &&
    block.subarray(0, Buffer.byteLength(name)).equals(Buffer.from(name)) &&
    name === entry.header.path && TAR_FLAGS[entry.type] === field(156, 1) &&
    octal(124, 12) === entry.size && mode === entry.mode && mode <= 0o7777 &&
    (entry.type !== "Directory" || entry.size === 0);
}

function readTarGz(raw, { distribution = false } = {}) {
  return new Promise((resolve, reject) => {
    if (raw[0] !== 0x1f || raw[1] !== 0x8b) throw new Error("expected a gzip archive");
    const parser = new Parser({ strict: true });
    const entries = [];
    const tar = distribution ? zlib.gunzipSync(raw) : raw;
    let offset = 0;
    parser.on("error", reject);
    parser.on("ignoredEntry", () => reject(new Error("unsupported tar entry")));
    // Upstream crates can use extended headers. Our distribution format
    // deliberately uses only short ustar paths and no name overrides.
    if (distribution) {
      parser.on("meta", () => reject(new Error("unsupported tar metadata")));
    }
    parser.on("entry", (entry) => {
      if (distribution) {
        if (!matchesDistributionHeader(tar.subarray(offset, offset + 512), entry)) {
          reject(new Error("unsupported distribution tar header"));
        }
        offset += 512 + Math.ceil(entry.size / 512) * 512;
      }
      const type = entry.type === "File" || entry.type === "OldFile" ? "file"
        : entry.type === "Directory" ? "directory"
        : entry.type === "SymbolicLink" ? "symlink" : "other";
      const chunks = [];
      entry.on("error", reject);
      entry.on("end", () => {
        entries.push({
          name: distribution ? entry.header.path : entry.path, type,
          mode: entry.mode & 0o7777, linkname: entry.linkpath,
          mtime: entry.mtime, data: Buffer.concat(chunks),
        });
      });
      entry.on("data", (chunk) => chunks.push(chunk));
    });
    parser.on("end", () => {
      if (distribution && (tar.length < offset + 1024 || tar.length % 512 || tar.subarray(offset).some(Boolean))) {
        reject(new Error("invalid distribution tar ending"));
      }
      resolve(entries);
    });
    parser.end(tar);
  });
}

function writeZip(entries) {
  return new Promise((resolve, reject) => {
    const parts = [];
    const zip = new Zip((error, bytes, final) => {
      if (error) return reject(error);
      parts.push(bytes);
      if (final) resolve(Buffer.concat(parts));
    });
    for (const { name, mode, type = "file", data = Buffer.alloc(0), attributes } of entries) {
      const file = new ZipDeflate(name);
      // DOS stores a local calendar date, not a UTC instant.
      file.mtime = new Date(1980, 0, 1);
      file.os = 3;
      const unixMode = type === "symlink" ? mode | 0o120000 : mode;
      file.attrs = attributes ?? (((unixMode << 16) | (type === "directory" ? 0x10 : 0)) >>> 0);
      zip.add(file);
      file.push(data, true);
    }
    zip.end();
  });
}

function zipType(name, attributes) {
  if (attributes & 0x400) return "other";
  const directory = name.endsWith("/");
  const type = (attributes >>> 16) & 0o170000;
  if (type === 0o120000) return "symlink";
  if (type !== 0 && type !== (directory ? 0o040000 : 0o100000)) return "other";
  return directory ? "directory" : "file";
}

function checkUnicodeFields(rawName, bytes, fields) {
  let parsed = 0;
  for (const { id, data } of fields) {
    parsed += 4 + data.length;
    if (id === 0x7075 && (data.length < 5 || data[0] !== 1 ||
        data.readUInt32LE(1) !== crc32.unsigned(rawName) || !data.subarray(5).equals(rawName))) {
      throw new Error("conflicting ZIP Unicode member name");
    }
  }
  if (parsed !== bytes.length) throw new Error("malformed ZIP extra field");
}

function checkZipMember(raw, entry, local, centralStart) {
  const flags = entry.generalPurposeBitFlag;
  const hasDescriptor = Boolean(flags & ZIP_DESCRIPTOR_FLAG);
  const localHasDescriptor = Boolean(local.generalPurposeBitFlag & ZIP_DESCRIPTOR_FLAG);
  if (!entry.fileNameRaw.equals(local.fileName) || (flags ^ local.generalPurposeBitFlag) & ZIP_UTF8_FLAG) {
    throw new Error("inconsistent ZIP member name");
  }
  if ((flags ^ local.generalPurposeBitFlag) & ~ZIP_DESCRIPTOR_FLAG || (hasDescriptor && !localHasDescriptor) ||
      (flags & ~(ZIP_UTF8_FLAG | ZIP_DESCRIPTOR_FLAG | 0x06)) || local.compressionMethod !== entry.compressionMethod ||
      ![0, 8].includes(entry.compressionMethod)) {
    throw new Error("unsupported or inconsistent ZIP member flags or compression");
  }
  const localExtraFields = yauzl.parseExtraFields(local.extraField);
  checkUnicodeFields(entry.fileNameRaw, local.extraField, localExtraFields);
  checkUnicodeFields(entry.fileNameRaw, entry.extraFieldRaw, entry.extraFields);
  if (entry.extraFields.some(({ id }) => id === 0x0001) || localExtraFields.some(({ id }) => id === 0x0001)) {
    throw new Error("ZIP64 members are outside the distribution format");
  }

  let end = local.fileDataStart + entry.compressedSize;
  if (localHasDescriptor) {
    // fflate puts bit 3 only in the local header and emits a signed ZIP32
    // descriptor. Other ZIP32 writers can set it in both headers.
    const signed = raw.subarray(end, end + 4).equals(ZIP_DESCRIPTOR);
    if (signed) end += 4;
    if ((!hasDescriptor && !signed) || end + 12 > centralStart) {
      throw new Error("invalid ZIP data descriptor");
    }
    if (raw.readUInt32LE(end) !== entry.crc32) throw new Error("ZIP CRC mismatch in data descriptor");
    if (raw.readUInt32LE(end + 4) !== entry.compressedSize || raw.readUInt32LE(end + 8) !== entry.uncompressedSize) {
      throw new Error("ZIP member size differs from the data descriptor");
    }
    end += 12;
  } else if (local.crc32 !== entry.crc32 || local.compressedSize !== entry.compressedSize ||
      local.uncompressedSize !== entry.uncompressedSize) {
    throw new Error("ZIP CRC or member size differs in the local header");
  }
  if (end > centralStart) throw new Error("ZIP member overlaps the central directory");
  return end;
}

function readZipData(raw, entry, start, name) {
  const compressed = raw.subarray(start, start + entry.compressedSize);
  if (entry.compressionMethod === 0) return Buffer.from(compressed);
  const { buffer, engine } = zlib.inflateRawSync(compressed, {
    info: true, maxOutputLength: Math.max(1, entry.uncompressedSize),
  });
  if (engine.bytesWritten !== compressed.length) throw new Error("extra ZIP compressed data: " + name);
  if (buffer.length !== entry.uncompressedSize) throw new Error("ZIP uncompressed size mismatch: " + name);
  return buffer;
}

async function readZip(raw) {
  const zip = await yauzl.fromBufferPromise(raw, { decodeStrings: false, validateEntrySizes: true });
  const entries = [];
  const ranges = [];
  try {
    // yauzl has located and parsed the EOCD and checked the comment length.
    // Read its ZIP32 directory boundary to account for the local descriptors.
    const eocd = raw.length - 22 - zip.comment.length;
    const centralStart = raw.readUInt32LE(eocd + 16);
    if (!raw.subarray(0, 4).equals(ZIP_LOCAL_HEADER) || raw.readUInt32LE(eocd + 4) !== 0 || centralStart > eocd) {
      throw new Error("invalid distribution ZIP bounds or disk number");
    }
    for await (const entry of zip.eachEntry()) {
      const local = await zip.readLocalFileHeaderPromise(entry);
      const end = checkZipMember(raw, entry, local, centralStart);
      ranges.push([entry.relativeOffsetOfLocalHeader, end]);
      const name = entry.fileNameRaw.toString("utf8");
      if (!Buffer.from(name).equals(entry.fileNameRaw) ||
          (!(entry.generalPurposeBitFlag & ZIP_UTF8_FLAG) && entry.fileNameRaw.some((byte) => byte >= 0x80))) {
        throw new Error("invalid ZIP member name encoding");
      }
      const attributes = entry.externalFileAttributes >>> 0;
      const directory = name.endsWith("/");
      if (!directory && attributes & 0x10) throw new Error("inconsistent ZIP directory attributes");
      if (directory && entry.uncompressedSize !== 0) throw new Error("ZIP directory contains data");
      const data = readZipData(raw, entry, local.fileDataStart, name);
      if (crc32.unsigned(data) !== entry.crc32) throw new Error("ZIP CRC mismatch: " + name);
      entries.push({
        name, type: zipType(name, attributes), mode: (attributes >>> 16) & 0o7777,
        attributes, data, mtime: entry.getLastModDate({ forceDosFormat: true, timezone: "UTC" }),
      });
    }
  } finally {
    zip.close();
  }
  ranges.sort(([left], [right]) => left - right);
  if (ranges.some(([start], index) => index > 0 && ranges[index - 1][1] > start)) {
    throw new Error("overlapping ZIP member records");
  }
  return entries;
}

const WINDOWS_DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])$/iu;

function validateZipEntries(rawEntries) {
  const paths = new Map();
  const members = new Set();
  return rawEntries.map(({ name: original, attributes }) => {
    const directory = original.endsWith("/");
    const name = directory ? original.slice(0, -1) : original;
    const parts = name.split("/");
    if (parts.some((part) => !part || /[<>:"|?*\\\x00-\x1f]|[ .]$/.test(part) ||
        WINDOWS_DEVICE.test(part.split(".", 1)[0].replace(/ +$/, "")))) {
      throw new Error(`unsafe ZIP member: ${JSON.stringify(original)}`);
    }
    const mode = attributes >>> 16;
    const fileType = mode & 0o170000;
    if (fileType !== 0 && fileType !== (directory ? 0o040000 : 0o100000)) {
      throw new Error(`unsupported ZIP member type: ${JSON.stringify(name)}`);
    }
    if (attributes & 0x400) throw new Error(`ZIP member is a reparse point: ${JSON.stringify(name)}`);
    if (members.has(name)) throw new Error(`duplicate ZIP member: ${JSON.stringify(name)}`);
    members.add(name);
    for (let i = 1; i <= parts.length; ++i) {
      const member = parts.slice(0, i).join("/");
      const isDirectory = i < parts.length || directory;
      const key = member.toLowerCase().toUpperCase();
      const previous = paths.get(key);
      if (previous && (previous.name !== member || previous.directory !== isDirectory)) {
        throw new Error(`ZIP member collides with another path: ${JSON.stringify(member)}`);
      }
      paths.set(key, { name: member, directory: isDirectory });
    }
    return { name, mode: mode & 0o7777, directory };
  });
}

module.exports = { readTarGz, readZip, validateZipEntries, writeTarGz, writeZip };
