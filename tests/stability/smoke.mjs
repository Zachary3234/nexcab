// Run a two-daemon Linux loopback rehearsal with fresh private state.
import fs from 'node:fs'
import path from 'node:path'
import net from 'node:net'
import http from 'node:http'
import { createHash } from 'node:crypto'
import { spawn, execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { staircase, limits } from './ladder.mjs'
import { exercise } from './faults.mjs'
import ports from '../fixtures/ports.cjs'

const HOST = '127.0.0.1'
const LADDER_START = 21000
const LADDER_SIZE = 600
const exec = promisify(execFile)
let cleaning = false, cancelled = false
const cancellation = new AbortController()
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => {
  cancelled = true
  if (!cleaning) cancellation.abort()
})
function checkCancelled() { if (cancelled) throw Error('interrupted') }
export async function waitFor(probe, label, seconds = 25) {
  const deadline = performance.now() + seconds * 1000
  while (performance.now() < deadline) {
    checkCancelled()
    const result = await probe()
    if (result) return result
    await sleep(150)
  }
  throw Error(`timeout waiting for ${label}`)
}
export function field(output, key) {
  const line = output.split(/\r?\n/).find(line => line.startsWith(key + ': '))
  if (!line) throw Error(`missing ${key}`)
  return line.slice(key.length + 2).trim()
}
export async function get(port, target) {
  return new Promise((resolve, reject) => {
    const req = http.get({host: HOST, port, path: target, agent: false, timeout: 5000}, res => {
      const chunks = []
      res.on('data', chunk => chunks.push(chunk))
      res.on('end', () => resolve([res.statusCode, Buffer.concat(chunks), res.headers.location]))
      res.on('error', reject)
    })
    req.on('timeout', () => req.destroy(Error('timeout')))
    req.on('error', reject)
  })
}
async function listen(server, port = 0) {
  checkCancelled()
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, HOST, resolve) })
  return server.address().port
}
async function close(server) { await new Promise(resolve => server.close(resolve)) }
function upstream() {
  const server = http.createServer((req, res) => {
    if (req.url !== '/short' && req.url !== '/stream') { res.writeHead(404); res.end(); return }
    const stream = req.url === '/stream', body = stream ? 'data: ok\n\n' : 'ok'
    res.writeHead(200, {'Content-Type': stream ? 'text/event-stream' : 'text/plain', 'Content-Length': Buffer.byteLength(body) * (stream ? 2 : 1)})
    res.write(body)
    if (stream) setTimeout(() => res.end(body), 200); else res.end()
  })
  server.timeout = 10000
  server.on('upgrade', (req, socket, head) => {
    if (req.url !== '/ws' || req.headers.upgrade?.toLowerCase() !== 'websocket') { socket.destroy(); return }
    const key = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${key}\r\n\r\n`)
    let pending = head
    const consume = chunk => {
      pending = Buffer.concat([pending, chunk])
      while (pending.length >= 2) {
        const opcode = pending[0], n = pending[1]
        if (![0x81, 0x88].includes(opcode) || n < 128 || n > 253) { socket.destroy(); return }
        const length = n - 128
        if (pending.length < 6 + length) return
        const body = Buffer.from(pending.subarray(6, 6 + length))
        for (let i = 0; i < length; i++) body[i] ^= pending[2 + i % 4]
        pending = pending.subarray(6 + length)
        socket.write(Buffer.concat([Buffer.from([opcode, length]), body]))
        if (opcode === 0x88) { socket.end(); return }
      }
    }
    socket.on('error', () => {})
    socket.setTimeout(10000, () => socket.destroy())
    consume(Buffer.alloc(0)); socket.on('data', consume)
  })
  return server
}
async function allocate(ladder) {
  checkCancelled()
  if (!ladder) return ports.freeLoopbackPorts(6)
  const check = net.createServer()
  await listen(check, LADDER_START)
  try {
    const pool = Array.from({length: LADDER_SIZE}, (_, index) => LADDER_START + index)
    return [...await ports.freeLoopbackPorts(5, pool), LADDER_START]
  } finally { await close(check) }
}
async function daemon(binary, root, name, record, [node, gateway, mapping], poolSize = 1) {
  const home = path.join(root, name); fs.mkdirSync(home, {mode: 0o700})
  const env = {...process.env, XDG_RUNTIME_DIR: home}
  const end = mapping + poolSize - 1
  checkCancelled()
  record('pool', {start: mapping, end}); record('allocated', {name, node, gateway, mapping})
  fs.writeFileSync(path.join(home, 'config.toml'), `[daemon]\nname = "${name}"\nport = ${node}\nlisten = ["${HOST}"]\nmode = "${name}"\ngateway = "${HOST}:${gateway}"\ntcp_pool = [${mapping}, ${end}]\n`)
  const processHandle = spawn(path.join(binary, 'nexcabd'), ['--home', home], {env, stdio: 'ignore'})
  let exitCode, spawnError
  processHandle.on('error', e => { spawnError = e })
  processHandle.on('exit', (code, sig) => { exitCode = code ?? `signal ${sig}` })
  const cli = async (...args) => {
    checkCancelled()
    try {
      return (await exec(path.join(binary, 'nexcab'), args.map(String), {
        env, signal: cancellation.signal, timeout: 30000, killSignal: 'SIGKILL',
      })).stdout
    }
    catch (e) {
      checkCancelled()
      if (e.killed) throw Error(`${name} ${args[0]} timed out`)
      if (args.length === 1 && args[0] === 'status' && exitCode === undefined && !spawnError) return ''
      if (args.join(' ') === 'service list' && e.code === 5 && e.stderr?.includes('response_too_large')) { const error = Error('response_too_large'); error.name = 'OverflowError'; throw error }
      throw Error(`${name} ${args[0]} failed (${e.code})`)
    }
  }
  const stop = async () => {
    cleaning = true
    try {
      if (exitCode === undefined && !spawnError) processHandle.kill('SIGINT')
      if (exitCode === undefined && !spawnError) {
        await new Promise(resolve => {
          const timer = setTimeout(() => { processHandle.kill('SIGKILL') }, 15000)
          processHandle.once('close', () => { clearTimeout(timer); resolve() })
        })
      }
      record('stopped', {name, exit_code: exitCode ?? null})
      if (spawnError || exitCode !== 0) throw Error(`${name} exited with ${exitCode ?? spawnError}`)
    } finally { cleaning = false }
  }
  try {
    record('started', {name, pid: processHandle.pid})
    const identity = await waitFor(async () => {
      if (spawnError) throw spawnError
      const status = await cli('status')
      if (status.includes('daemon: running') && (await get(gateway, '/api/directory'))[0] === 200) return field(status, 'node_id')
    }, name)
    return {cli, node, gateway, mapping, identity, pid: processHandle.pid, stop, alive: () => exitCode === undefined}
  } catch (e) { await stop(); throw e }
}
async function main() {
  const argv = process.argv.slice(2), flags = new Set()
  while (argv[0]?.startsWith('--')) flags.add(argv.shift())
  if ([...flags].some(x => !['--ladder', '--faults'].includes(x)) || argv.length !== 3 || !/^\d+$/.test(argv[1]) || +argv[1] < 1 || +argv[1] > 86400) throw Error('usage: smoke.mjs [--ladder] [--faults] BIN_DIR SECONDS OUTPUT')
  const [bin, seconds, output] = [path.resolve(argv[0]), +argv[1], path.resolve(argv[2])]
  fs.mkdirSync(output, {mode: 0o700}); const log = fs.openSync(path.join(output, 'events.jsonl'), 'wx')
  const record = (event, data = {}) => fs.writeSync(log, JSON.stringify({event, monotonic: performance.now() / 1000, ...data}) + '\n')
  let root, webServer, tcpServer, owner, client, failed = false
  try {
    root = fs.mkdtempSync(path.join(path.dirname(output), 'nx-smoke-')); record('begin', {root, seconds})
    webServer = upstream(); const web = await listen(webServer)
    tcpServer = net.createServer(socket => { socket.setTimeout(10000, () => socket.destroy()); socket.on('error', () => {}); socket.pipe(socket) }); const tcp = await listen(tcpServer)
    const ladder = flags.has('--ladder'), allocated = await allocate(ladder)
    owner = await daemon(bin, root, 'passive', record, allocated.slice(0, 3))
    client = await daemon(bin, root, 'active', record, allocated.slice(3), ladder ? LADDER_SIZE : 1)
    const {cli, gateway, mapping, pid} = client, identity = owner.identity
    const service = path.join(root, 'smoke.toml')
    fs.writeFileSync(service, `name = "Stability"\nvisibility = "shared"\n[[entries]]\nid = "probe"\nendpoint_type = "http_path"\nendpoint = "/probe/"\nupstream = "http://${HOST}:${web}/"\nwebsocket = true\nws_allow_missing_origin = true\n[[entries]]\nid = "echo"\nendpoint_type = "tcp_port"\nupstream = "${HOST}:${tcp}"\n`)
    await owner.cli('service', 'add', service)
    const token = field(await owner.cli('node', 'invite', '--mode', 'mutual', '--ttl', '120'), 'token')
    const pin = 'SHA256:' + Buffer.from(identity, 'hex').toString('base64').replace(/=+$/, '')
    await cli('node', 'join', `${HOST}:${owner.node}`, '--token', token, '--pin', pin); record('joined')
    const base = `/node:${identity}/api/probe/`, [status, body] = await get(owner.gateway, '/api/directory')
    const entries = JSON.parse(body).services.map(e => e.entry_id).sort()
    if (status !== 200 || JSON.stringify(entries) !== JSON.stringify(['echo', 'probe'])) throw Error('owner directory mismatch')
    const expected = `source_node_id=${identity} entry_id=echo assigned_port=${mapping} `
    await waitFor(async () => (await cli('service', 'list')).includes(expected), 'remote directory projection'); record('directory')
    await waitFor(async () => { const [s, b] = await get(gateway, base + 'short'); return s === 200 && b.equals(Buffer.from('ok')) }, 'HTTP forwarding')
    const [s, , location] = await get(gateway, `/node:${identity}/tcp/echo`), target = new URL(location)
    if (s !== 302 || target.hostname !== HOST || +target.port !== mapping) throw Error(`unexpected TCP mapping (HTTP ${s})`)
    await new Promise((resolve, reject) => { const socket = net.connect(mapping, HOST, () => socket.write('probe')); socket.setTimeout(5000, () => socket.destroy(Error('timeout'))); socket.once('data', b => { socket.destroy(); b.equals(Buffer.from('probe')) ? resolve() : reject(Error('mapped TCP echo failed')) }); socket.on('error', reject) })
    record('forwarding', {http: web, tcp})
    checkCancelled()
    if (ladder) {
      await limits(mapping, record, waitFor)
      checkCancelled()
      await staircase(owner.cli, cli, root, tcp, pid, identity, record, waitFor)
    }
    checkCancelled()
    await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [fileURLToPath(new URL('./load.mjs', import.meta.url)), String(pid), `http://${HOST}:${gateway}${base}`, String(mapping), String(seconds), path.join(output, 'load')], {stdio: 'inherit'})
      let timer = setTimeout(() => child.kill('SIGKILL'), (seconds + 90) * 1000)
      function interrupt() {
        child.kill('SIGINT')
        clearTimeout(timer)
        timer = setTimeout(() => child.kill('SIGKILL'), 15000)
      }
      cancellation.signal.addEventListener('abort', interrupt, {once: true})
      child.once('error', reject)
      child.once('close', (code, sig) => {
        clearTimeout(timer)
        cancellation.signal.removeEventListener('abort', interrupt)
        code === 0 ? resolve() : reject(Error(`load exited with ${code ?? sig}`))
      })
    })
    checkCancelled()
    record('load_complete')
    if (flags.has('--faults')) await exercise(owner, client, root, web, record, waitFor, get, field, pin)
    checkCancelled()
    if (!owner.alive() || !client.alive()) throw Error('daemon exited during rehearsal')
  } catch (error) { failed = true; record('failed', {error: error.name}); throw error }
  finally {
    try {
      try { if (client) await client.stop() } finally { try { if (owner) await owner.stop() } finally { if (tcpServer?.listening) await close(tcpServer); if (webServer?.listening) await close(webServer); if (root) fs.rmSync(root, {recursive: true, force: true}) } }
    } catch (error) { if (!failed) record('failed', {error: error.name}); throw error }
    finally { fs.closeSync(log) }
  }
  // The log is reopened after cleanup so completion follows stopped events.
  if (cancelled) {
    fs.appendFileSync(path.join(output, 'events.jsonl'), JSON.stringify({event: 'failed', monotonic: performance.now() / 1000, error: 'InterruptedError'}) + '\n')
    throw Error('interrupted')
  }
  fs.appendFileSync(path.join(output, 'events.jsonl'), JSON.stringify({event: 'complete', monotonic: performance.now() / 1000}) + '\n')
}
main().catch(e => { console.error(e); process.exitCode = 1 })
