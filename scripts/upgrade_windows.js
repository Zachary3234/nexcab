"use strict";

const fs = require("node:fs");
const path = require("node:path");

let platform;

function windowsPlatform() {
  if (platform) return platform;
  const koffi = require("./node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node");
  if (koffi.version !== "3.5.1" || process.arch !== "x64") {
    throw new Error("Windows upgrade requires the packaged Koffi 3.5.1 x64 runtime");
  }
  const kernel = koffi.load(path.join(process.env.SystemRoot, "System32", "kernel32.dll"));
  const open = kernel.func("uintptr_t CreateFileW(str16,uint32_t,uint32_t,uintptr_t,uint32_t,uint32_t,uintptr_t)");
  const lock = kernel.func("int LockFileEx(uintptr_t,uint32_t,uint32_t,uint32_t,uint32_t,void *)");
  const fileInfo = kernel.func("int GetFileInformationByHandle(uintptr_t,void *)");
  const finalPath = kernel.func("uint32_t GetFinalPathNameByHandleW(uintptr_t,void *,uint32_t,uint32_t)");
  const close = kernel.func("int CloseHandle(uintptr_t)");
  const lastError = kernel.func("uint32_t GetLastError()");
  const overlapped = koffi.struct({
    internal: "uintptr_t",
    internalHigh: "uintptr_t",
    offset: "uint32_t",
    offsetHigh: "uint32_t",
    event: "uintptr_t",
  });
  if (koffi.sizeof(overlapped) !== 32 || koffi.offsetof(overlapped, "event") !== 24) {
    throw new Error("unexpected Windows OVERLAPPED layout");
  }

  const attributes = kernel.func("uint32_t GetFileAttributesW(str16)");
  const driveType = kernel.func("uint32_t GetDriveTypeW(str16)");
  const volumeInfo = kernel.func("int GetVolumeInformationW(str16,uintptr_t,uint32_t,uintptr_t,uintptr_t,uintptr_t,void *,uint32_t)");
  const absolutePath = kernel.func("uint32_t GetFullPathNameW(str16,uint32_t,void *,uintptr_t)");
  function canonical(location) {
    if (typeof location !== "string" || !location.trim() || /^[\\/]{2}|^[a-z]:(?![\\/])|[\x00-\x1f]/i.test(location) ||
        location.replace(/^[a-z]:/i, "").split(/[\\/]/).some((part) =>
          !["", ".", ".."].includes(part) && /[<>:"|?*]|[ .]$/.test(part))) {
      throw new Error(`unsafe Windows path: ${location}`);
    }
    const normalized = Buffer.alloc(65536);
    const length = absolutePath(location.replaceAll("/", "\\"), normalized.length / 2, normalized, 0);
    if (!length || length >= normalized.length / 2) throw new Error(`cannot make Windows path absolute: ${location}`);
    const full = normalized.toString("utf16le", 0, length * 2).replace(/\\+$/, "");
    const root = path.parse(full).root;
    if (!/^[a-z]:\\$/i.test(root) || full.slice(root.length).split("\\").some((part) =>
      !part || /[<>:"|?*\x00-\x1f]|[ .]$|^(?:nul|con|prn|aux|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part))) {
      throw new Error(`unsafe Windows path: ${location}`);
    }
    const filesystem = Buffer.alloc(64);
    if (driveType(root) !== 3 || !volumeInfo(root, 0, 0, 0, 0, 0, filesystem, 32) ||
        filesystem.toString("utf16le").split("\0")[0] !== "NTFS") {
      throw new Error(`expected a local NTFS volume: ${location}`);
    }
    let cursor = full;
    let nearest = null;
    while (cursor !== root) {
      const flags = attributes(cursor);
      if (flags !== 0xffffffff) {
        if (flags & 0x400) throw new Error(`reparse point in Windows path: ${cursor}`);
        nearest ||= cursor;
      } else if (![2, 3].includes(lastError())) {
        throw new Error(`cannot inspect Windows path: ${cursor}`);
      }
      cursor = path.dirname(cursor);
    }
    if (nearest && fs.realpathSync.native(nearest).toUpperCase() !== nearest.toUpperCase()) {
      throw new Error(`Windows alias path is rejected: ${location}`);
    }
    return full;
  }

  function acquire(location, { prefix = false, create = false } = {}) {
    canonical(location);
    const stat = fs.lstatSync(location, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) {
      throw new Error(`unsafe Windows lock file: ${location}`);
    }
    // Never inherit the handle or permit another writer to rename the lock.
    const share = prefix ? 0 : 3;
    const disposition = create ? 4 : 3;
    const handle = open(location, 0xc0000000, share, 0, disposition, 0x00200080, 0);
    if (BigInt(handle) === 0xffffffffffffffffn) {
      const error = lastError();
      throw Object.assign(new Error(`CreateFileW failed (${error}) for ${location}`), { win32: error });
    }
    try {
      const information = Buffer.alloc(52);
      const resolved = Buffer.alloc(65536);
      const length = finalPath(handle, resolved, resolved.length / 2, 0);
      const canonical = resolved.toString("utf16le", 0, length * 2);
      if (!fileInfo(handle, information) || (information.readUInt32LE(0) & 0x410) ||
          information.readUInt32LE(40) !== 1 || !length || length >= resolved.length / 2 ||
          canonical.slice(4).toUpperCase() !== path.resolve(location).toUpperCase()) {
        throw new Error(`unsafe Windows lock handle: ${location}`);
      }
      if (!prefix && !lock(handle, 3, 0, 0xffffffff, 0xffffffff, Buffer.alloc(32))) {
        const error = lastError();
        throw Object.assign(new Error(`LockFileEx failed (${error}) for ${location}`), { win32: error });
      }
    } catch (error) {
      close(handle);
      throw error;
    }
    let held = true;
    return () => {
      if (!held) return;
      if (!close(handle)) throw new Error(`cannot close Windows lock: ${location}`);
      held = false;
    };
  }

  const move = kernel.func("int MoveFileExW(str16,str16,uint32_t)");
  function rename(source, destination, replace = false) {
    canonical(source);
    canonical(destination);
    const flags = 8 | (replace ? 1 : 0);
    if (!move(source, destination, flags)) {
      const error = lastError();
      const failure = new Error(`MoveFileExW failed (${error}): ${source} -> ${destination}`);
      if (error === 80 || error === 183) failure.code = "EEXIST";
      throw failure;
    }
  }

  const scm = koffi.load(path.join(process.env.SystemRoot, "System32", "advapi32.dll"));
  const openManager = scm.func("uintptr_t OpenSCManagerW(uintptr_t,uintptr_t,uint32_t)");
  const openService = scm.func("uintptr_t OpenServiceW(uintptr_t,str16,uint32_t)");
  const closeService = scm.func("int CloseServiceHandle(uintptr_t)");
  const controlService = scm.func("int ControlService(uintptr_t,uint32_t,void *)");
  const startService = scm.func("int StartServiceW(uintptr_t,uint32_t,uintptr_t)");
  const queryConfig = scm.func("int QueryServiceConfigW(uintptr_t, void *, uint32_t, void *)");
  const queryStatus = scm.func("int QueryServiceStatusEx(uintptr_t,uint32_t,void *,uint32_t,void *)");
  const configLayout = koffi.struct({
    type: "uint32_t", start: "uint32_t", error: "uint32_t", command: "str16",
    group: "uintptr_t", tag: "uint32_t", dependencies: "uintptr_t", account: "str16", display: "uintptr_t",
  });
  function inspectService(service) {
    const needed = Buffer.alloc(4);
    queryConfig(service, null, 0, needed);
    const size = needed.readUInt32LE(0);
    if (size < koffi.sizeof(configLayout) || size > 8192) throw new Error("invalid Windows service configuration size");
    const config = Buffer.alloc(size);
    const status = Buffer.alloc(36);
    if (!queryConfig(service, config, size, needed) || !queryStatus(service, 0, status, status.length, needed)) {
      throw new Error(`Windows service query failed (${lastError()})`);
    }
    const decoded = koffi.decode(config, configLayout);
    return {
      command: decoded.command, account: decoded.account, enabled: String(decoded.start),
      state: status.readUInt32LE(4), pid: status.readUInt32LE(28),
    };
  }

  function serviceStatus() {
    const manager = openManager(0, 0, 1);
    if (!manager) throw new Error(`OpenSCManagerW failed (${lastError()})`);
    try {
      const service = openService(manager, "NexCabDaemon", 5);
      if (!service) {
        const error = lastError();
        if (error === 1060) return null;
        throw new Error(`OpenServiceW query failed (${error})`);
      }
      try {
        return inspectService(service);
      } finally {
        closeService(service);
      }
    } finally {
      closeService(manager);
    }
  }

  function control(verb, canControl) {
    const access = 5 | (verb === "stop" ? 0x20 : 0x10);
    const manager = openManager(0, 0, 1);
    if (!manager) throw new Error(`OpenSCManagerW failed (${lastError()})`);
    try {
      const service = openService(manager, "NexCabDaemon", access);
      if (!service) throw new Error(`OpenServiceW failed (${lastError()})`);
      try {
        if (!canControl(inspectService(service))) throw new Error("Windows SCM ownership changed before control");
        const result = verb === "stop"
          ? controlService(service, 1, Buffer.alloc(28))
          : startService(service, 0, 0);
        if (!result) throw new Error(`Windows service ${verb} failed (${lastError()})`);
      } finally {
        closeService(service);
      }
    } finally {
      closeService(manager);
    }
  }

  const getConsole = kernel.func("uintptr_t GetConsoleWindow()");
  const allocateConsole = kernel.func("int AllocConsole()");
  const createProcess = kernel.func("int CreateProcessW(str16,void *,uintptr_t,uintptr_t,int,uint32_t,uintptr_t,uintptr_t,void *,void *)");
  const wait = kernel.func("uint32_t WaitForSingleObject(uintptr_t,uint32_t)");
  const sendBreak = kernel.func("int GenerateConsoleCtrlEvent(uint32_t,uint32_t)");
  const exitCode = kernel.func("int GetExitCodeProcess(uintptr_t,void *)");
  const pipeServer = kernel.func("int GetNamedPipeServerProcessId(uintptr_t,void *)");

  const openProcess = kernel.func("uintptr_t OpenProcess(uint32_t,int,uint32_t)");
  const processImage = kernel.func("int QueryFullProcessImageNameW(uintptr_t,uint32_t,void *,void *)");
  function pinProcess(pid, executable) {
    const handle = openProcess(0x101000, 0, pid);
    if (!handle) throw new Error("cannot pin the Windows verification process");
    try {
      const output = Buffer.alloc(65536);
      const size = Buffer.alloc(4);
      size.writeUInt32LE(output.length / 2);
      if (!processImage(handle, 0, output, size) ||
          output.toString("utf16le", 0, size.readUInt32LE(0) * 2).toUpperCase() !== executable.toUpperCase()) {
        throw new Error("Windows verification process executable differs");
      }
    } catch (error) {
      close(handle);
      throw error;
    }
    return { pid, exited: () => wait(handle, 0) !== 258, dispose: () => close(handle) };
  }

  function startTransient(executable, home, instance) {
    if (!getConsole() && !allocateConsole()) throw new Error(`AllocConsole failed (${lastError()})`);
    const command = Buffer.from(`"${executable}" --home "${home}"\0`, "utf16le");
    const startup = Buffer.alloc(104);
    const processInformation = Buffer.alloc(24);
    startup.writeUInt32LE(startup.length);
    const previous = process.env.USERNAME;
    try {
      process.env.USERNAME = instance;
      if (!createProcess(executable, command, 0, 0, 0, 0x200, 0, 0, startup, processInformation)) {
        throw new Error(`CreateProcessW failed (${lastError()})`);
      }
    } finally {
      if (previous === undefined) delete process.env.USERNAME;
      else process.env.USERNAME = previous;
    }
    const processHandle = processInformation.readBigUInt64LE(0);
    close(processInformation.readBigUInt64LE(8));
    const pid = processInformation.readUInt32LE(16);
    return {
      pid,
      exited: () => wait(processHandle, 0) === 0,
      stop(timeout) {
        const done = wait(processHandle, 0) === 0 ||
          (sendBreak(1, pid) && wait(processHandle, timeout) === 0);
        const code = Buffer.alloc(4);
        const verified = done && exitCode(processHandle, code);
        close(processHandle);
        return { confirmed: Boolean(done), code: verified ? code.readUInt32LE(0) : null };
      },
    };
  }

  function pipePid(instance) {
    const pipe = `\\\\.\\pipe\\nexcab-admin-${instance}`;
    const handle = open(pipe, 0xc0000000, 0, 0, 3, 0, 0);
    if (BigInt(handle) === 0xffffffffffffffffn) return null;
    try {
      const output = Buffer.alloc(4);
      return pipeServer(handle, output) ? output.readUInt32LE(0) : null;
    } finally {
      close(handle);
    }
  }

  const ipHelper = koffi.load(path.join(process.env.SystemRoot, "System32", "iphlpapi.dll"));
  const sockets = koffi.load(path.join(process.env.SystemRoot, "System32", "ws2_32.dll"));
  const tcpTable = ipHelper.func("uint32_t GetExtendedTcpTable(void *,void *,int,uint32_t,uint32_t,uint32_t)");
  const parseAddress = sockets.func("int InetPtonW(int,str16,void *)");
  function listenerPids(port, host) {
    const ipv6 = host.includes(":");
    const family = ipv6 ? 23 : 2;
    const address = Buffer.alloc(ipv6 ? 16 : 4);
    if (parseAddress(family, host, address) !== 1) throw new Error("invalid Windows listener address");
    const needed = Buffer.alloc(4);
    const ownerPidListener = 3;
    if (tcpTable(null, needed, 0, family, ownerPidListener, 0) !== 122) {
      throw new Error("could not size Windows listener table");
    }
    const table = Buffer.alloc(needed.readUInt32LE(0));
    if (tcpTable(table, needed, 0, family, ownerPidListener, 0) !== 0) {
      throw new Error("could not query Windows listener table");
    }
    const stride = ipv6 ? 56 : 24;
    const localAddress = ipv6 ? 0 : 4;
    const localPort = ipv6 ? 20 : 8;
    const owner = ipv6 ? 52 : 20;
    const count = table.readUInt32LE(0);
    if (count > Math.floor((table.length - 4) / stride)) throw new Error("invalid Windows listener table");
    const result = [];
    for (let index = 0; index < count; index++) {
      const row = 4 + stride * index;
      if (table.readUInt16BE(row + localPort) === port &&
          table.subarray(row + localAddress, row + localAddress + address.length).equals(address)) {
        result.push(table.readUInt32LE(row + owner));
      }
    }
    return result;
  }

  platform = { acquire, rename, control, serviceStatus, startTransient, pipePid, listenerPids, canonical, pinProcess };
  return platform;
}

module.exports = { windowsPlatform };
