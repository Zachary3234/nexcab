"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { gzipSync, gunzipSync } = require("node:zlib");
const crc32 = require("buffer-crc32");
const { zipSync } = require("fflate");
const { Header } = require("tar");
const { readTarGz, readZip, validateZipEntries, writeTarGz, writeZip } = require("../../scripts/lib/archive.js");
const { parseStrictJson } = require("../../scripts/lib/metadata.js");

const entries = [
  { name: "bin/", mode: 0o755, type: "directory" },
  { name: "bin/app", mode: 0o755, data: Buffer.from([0, 255, 13, 10]) },
  { name: "bin/app", mode: 0o644, data: Buffer.from("second") },
  { name: "alias", mode: 0o777, type: "symlink", linkname: "bin/app" },
];

for (const [name, write, read, year] of [
  ["ZIP", writeZip, readZip, 1980],
  ["tar.gz", writeTarGz, (raw) => readTarGz(raw, { distribution: true }), 2025],
]) {
  test(name + " preserves order, duplicates, types, timestamps and permissions", async () => {
    const archive = await write(entries);
    assert.deepEqual(archive, await write(entries));
    const actual = await read(archive);
    assert.equal(actual.length, entries.length);
    for (const [i, item] of actual.entries()) {
      const expected = entries[i];
      assert.equal(item.name, expected.name);
      assert.equal(item.type, expected.type ?? "file");
      assert.equal(item.mode, expected.mode);
      assert.deepEqual(item.data, expected.data ?? Buffer.alloc(0));
      assert.equal(item.mtime.toISOString(), year + "-01-01T00:00:00.000Z");
    }
    await assert.rejects(() => read(archive.subarray(0, 12)));
  });
}

test("ZIP reader checks central directory CRC and local file names before accepting data", async () => {
  const valid = await writeZip([entries[1]]);
  const changedName = Buffer.from(valid);
  const name = changedName.indexOf("bin/app");
  assert.ok(name > 0);
  changedName[name] = 0x61;
  await assert.rejects(() => readZip(changedName), /inconsistent ZIP member name/);
  const changedCrc = Buffer.from(valid);
  const header = changedCrc.indexOf(Buffer.from("PK\x01\x02"));
  assert.ok(header > name);
  changedCrc[header + 16] ^= 1;
  await assert.rejects(() => readZip(changedCrc), /CRC mismatch/);
  const differentEncoding = await writeZip([{ name: "doc/说明.txt", mode: 0o644, data: Buffer.from("text") }]);
  assert.ok(differentEncoding[7] & 0x08);
  differentEncoding[7] &= ~0x08;
  await assert.rejects(() => readZip(differentEncoding), /inconsistent ZIP member name/);
});

test("ZIP32 descriptor binds CRC and both sizes to fflate's central directory", async () => {
  const valid = await writeZip([entries[1]]);
  const central = valid.readUInt32LE(valid.length - 6);
  const descriptor = central - 16;
  assert.deepEqual(valid.subarray(descriptor, descriptor + 4), Buffer.from("PK\x07\x08"));
  assert.equal(valid.readUInt16LE(6) & 8, 8);
  assert.equal(valid.readUInt16LE(central + 8) & 8, 0);
  for (const [offset, diagnostic] of [
    [0, /invalid ZIP data descriptor/],
    [4, /CRC mismatch in data descriptor/],
    [8, /size differs from the data descriptor/],
    [12, /size differs from the data descriptor/],
  ]) {
    const mutated = Buffer.from(valid);
    mutated[descriptor + offset] ^= 1;
    await assert.rejects(() => readZip(mutated), diagnostic);
  }

  const bothFlags = Buffer.from(valid);
  bothFlags[central + 8] |= 8;
  assert.equal((await readZip(bothFlags))[0].name, "bin/app");
  bothFlags[6] &= ~8;
  await assert.rejects(() => readZip(bothFlags), /inconsistent ZIP member flags/);
});

test("ZIP32 without a descriptor requires local CRC, sizes and compression to agree", async () => {
  const valid = await writeZip([entries[1]]);
  const central = valid.readUInt32LE(valid.length - 6);
  const descriptor = central - 16;
  const local = Buffer.concat([valid.subarray(0, descriptor), valid.subarray(central)]);
  local[6] &= ~8;
  valid.copy(local, 14, central + 16, central + 28);
  local.writeUInt32LE(descriptor, local.length - 6);
  assert.equal((await readZip(local))[0].name, "bin/app");
  for (const [offset, diagnostic] of [
    [8, /inconsistent ZIP member flags or compression/],
    [14, /differs in the local header/],
    [18, /differs in the local header/],
    [22, /differs in the local header/],
  ]) {
    const mutated = Buffer.from(local);
    mutated[offset] ^= 1;
    await assert.rejects(() => readZip(mutated), diagnostic);
  }
});

test("ZIP32 rejects DOS directory flags on a regular member", async () => {
  const bad = await writeZip([{ ...entries[1], attributes: (0o755 << 16) | 0x10 }]);
  await assert.rejects(() => readZip(bad), /inconsistent ZIP directory attributes/);
});

test("ZIP32 rejects extra compressed bytes even when both records claim the size", async () => {
  const valid = await writeZip([entries[1]]);
  const central = valid.readUInt32LE(valid.length - 6);
  const descriptor = central - 16;
  const changed = Buffer.concat([valid.subarray(0, descriptor), Buffer.alloc(1), valid.subarray(descriptor)]);
  const size = valid.readUInt32LE(central + 20) + 1;
  changed.writeUInt32LE(size, descriptor + 1 + 8);
  changed.writeUInt32LE(size, central + 1 + 20);
  changed.writeUInt32LE(central + 1, changed.length - 6);
  await assert.rejects(() => readZip(changed), /extra ZIP compressed data/);
});

test("ZIP32 requires every Unicode path field to agree with its source name", async () => {
  const name = "doc/说明.txt";
  const original = Buffer.from(name);
  const field = Buffer.concat([Buffer.alloc(5), original]);
  field[0] = 1;
  field.writeUInt32LE(crc32.unsigned(original), 1);
  const make = (data) => Buffer.from(zipSync({ [name]: [Buffer.from("text"), { extra: { 0x7075: data } }] }));
  assert.equal((await readZip(make(field)))[0].name, name);
  for (const offset of [0, 1, 5]) {
    const changed = Buffer.from(field);
    changed[offset] ^= 1;
    await assert.rejects(() => readZip(make(changed)), /conflicting ZIP Unicode member name/);
  }
});

test("distribution archives reject tar name overrides even when the member otherwise matches", async () => {
  const metadata = Buffer.from("16 path=bin/alt\n");
  const parts = [];
  for (const [type, path, data] of [
    ["ExtendedHeader", "PaxHeader", metadata],
    ["File", "bin/app", Buffer.from("test")],
  ]) {
    const block = Buffer.alloc(512);
    new Header({ type, path, size: data.length, mode: 0o644 }).encode(block);
    parts.push(block, data, Buffer.alloc(512 - data.length));
  }
  const archive = gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));
  assert.equal((await readTarGz(archive))[0].name, "bin/alt");
  await assert.rejects(() => readTarGz(archive, { distribution: true }), /unsupported tar metadata/);
});

test("distribution tar checks preserve the short-name, type and end-marker contract", async () => {
  const bytes = gunzipSync(writeTarGz([entries[1]]));
  const check = (raw) => readTarGz(gzipSync(raw), { distribution: true });
  for (const mutation of ["prefix", "prefix-padding", "old-file-type", "magic", "version"]) {
    const other = Buffer.from(bytes);
    if (mutation === "prefix") {
      other.fill(0, 0, 100);
      other.write("app");
      other.write("bin", 345);
    } else if (mutation === "prefix-padding") {
      other[346] = 0x61;
    } else if (mutation === "old-file-type") {
      other[156] = 0;
    } else if (mutation === "magic") {
      other.write("vendor", 257);
    } else {
      other.write("99", 263);
    }
    other.fill(32, 148, 156);
    const sum = other.subarray(0, 512).reduce((a, b) => a + b, 0);
    other.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
    const archive = gzipSync(other);
    assert.equal((await readTarGz(archive))[0].name, "bin/app");
    await assert.rejects(() => check(other), /unsupported distribution tar header/);
  }
  await assert.rejects(() => check(Buffer.concat([Buffer.alloc(512), bytes])), /distribution tar/);
  await assert.rejects(() => check(Buffer.concat([bytes, bytes])), /distribution tar ending/);
});

test("a highly compressible distribution still round trips", async () => {
  const data = Buffer.alloc(16 * 1024 * 1024);
  const raw = writeTarGz([{ name: "bin/fixture", mode: 0o644, data }]);
  const [entry] = await readTarGz(raw, { distribution: true });
  assert.deepEqual(entry.data, data);
});

test("release JSON uses decoded field names and exact numeric literals", () => {
  for (const data of ['{"a":{"key":1,"\\u006bey":2}}', '{"a":1,}', '{"x":/*comment*/2}']) {
    assert.throws(() => parseStrictJson(data));
  }
  const numbers = [];
  parseStrictJson('[{"size":123},{"size":123.0},{"size":123e0}]', (path, value) => numbers.push([path, value]));
  assert.deepEqual(numbers, [[[0, "size"], "123"], [[1, "size"], "123.0"], [[2, "size"], "123e0"]]);
});

const metadata = (name, mode = 0, flags = 0) => ({ name, attributes: (mode << 16) | flags });

test("Windows ZIP metadata preserves entry order, permissions and directory markers", () => {
  assert.deepEqual(validateZipEntries([
    metadata("bin/nexcabd.exe", 0o100755),
    metadata("bin/", 0o040755, 0x10),
    metadata("doc/说明.txt", 0o100644),
    metadata("empty/", 0o041750),
    metadata("NULled.txt"),
  ]), [
    { name: "bin/nexcabd.exe", mode: 0o755, directory: false },
    { name: "bin", mode: 0o755, directory: true },
    { name: "doc/说明.txt", mode: 0o644, directory: false },
    { name: "empty", mode: 0o1750, directory: true },
    { name: "NULled.txt", mode: 0, directory: false },
  ]);
});

test("Windows ZIP rejects original names that could resolve to a different path", () => {
  const invalid = [
    "", "/", "/file", "../file", "a/./file", "a//file", "a//", "a\\file", "C:/file",
    "a:stream", "a./file", "a /file", "a\0b", "a\n", "a?", "a<", "a\"",
    "nUl.txt", "LPT¹.ext", "nested/COM3", "CONIN$.txt", "CONOUT$", "AUX .txt",
  ];
  for (const name of invalid) {
    assert.throws(() => validateZipEntries([metadata("valid"), metadata(name)]), /unsafe ZIP member/, JSON.stringify(name));
  }
});

test("Windows ZIP rejects file types and DOS reparse attributes before writing", () => {
  for (const entry of [
    metadata("link", 0o120777),
    metadata("fifo", 0o010644),
    metadata("directory", 0o040755),
    metadata("file/", 0o100644),
  ]) {
    assert.throws(() => validateZipEntries([entry]), /unsupported ZIP member type/);
  }
  for (const name of ["reparse", "reparse/"]) {
    assert.throws(() => validateZipEntries([metadata(name, 0, 0x400)]), /ZIP member is a reparse point/);
  }
});

test("Windows ZIP rejects duplicates and conflicts, including implied directory prefixes", () => {
  for (const names of [
    ["bin/a", "bin/a"], ["bin/", "bin/"], ["Bin/A", "Bin/a"], ["BIN/a", "bin/b"],
    ["bin/a", "bin"], ["bin", "bin/a"], ["bin", "bin/"], ["Straße/a", "STRASSE/b"],
  ]) {
    assert.throws(() => validateZipEntries(names.map((name) => metadata(name))), /duplicate ZIP member|collides/, names.join(", "));
  }
});
