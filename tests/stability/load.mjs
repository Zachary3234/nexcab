import { echoWs } from './ws.mjs'
import fs from 'node:fs'
import net from 'node:net'
import { setTimeout as sleep } from 'node:timers/promises'
import { execFileSync } from 'node:child_process'

const [pid, base, port, seconds, out] = process.argv.slice(2)
const positive = x => /^[1-9]\d*$/.test(x) && Number.isSafeInteger(Number(x))
if (!positive(pid) || !positive(port) || +port > 65535 || !positive(seconds) ||
    +seconds > 86400 || !/^http:\/\/127\.0\.0\.1:\d+\/[\w.:/-]*\/?$/.test(base) ||
    !base.endsWith('/') || !out) {
  throw Error('Node 22+ on Linux: load.mjs PID http://127.0.0.1:PORT/path/ TCP_PORT SECONDS NEW_DIR')
}
new URL(base)
const root = '/proc/' + pid
const hz = Number(execFileSync('getconf', ['CLK_TCK']))
const read = name => fs.readFileSync(root + '/' + name, 'utf8')
function sample() {
  const stat = read('stat').split(') ').at(-1).split(' ')
  const fds = fs.readdirSync(root + '/fd')
  const sockets = new Set()
  for (const fd of fds) {
    try {
      const id = fs.readlinkSync(root + '/fd/' + fd).match(/^socket:\[(\d+)\]$/)
      if (id) sockets.add(id[1])
    } catch (e) { if (e.code !== 'ENOENT') throw e }
  }
  let listen = 0, established = 0
  for (const table of ['tcp', 'tcp6']) {
    for (const line of read('net/' + table).trim().split('\n').slice(1)) {
      const fields = line.trim().split(/\s+/)
      if (!sockets.has(fields[9])) continue
      if (fields[3] === '0A') listen++
      if (fields[3] === '01') established++
    }
  }
  return { birth: stat[19], cpuSeconds: (+stat[11] + +stat[12]) / hz,
    rssKiB: +read('status').match(/VmRSS:\s+(\d+)/)[1], threads: +stat[17],
    fds: fds.length, sockets: sockets.size, listen, established }
}

function echo(value, signal) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(+port, '127.0.0.1')
    let done = false
    function finish(ok) {
      if (done) return
      done = true
      socket.destroy()
      if (ok) resolve()
      else reject(Error('echo'))
    }
    signal.addEventListener('abort', () => finish(false), {once: true})
    let received = ''
    socket.once('connect', () => socket.write(value))
    socket.on('data', chunk => {
      received += chunk
      if (received.length >= value.length) finish(received === value)
    })
    socket.on('error', () => finish(false))
    socket.on('close', () => finish(false))

  })
}

async function request(kind, value, signal) {
  if (kind === 'ws') return echoWs(base.replace('http:', 'ws:') + 'ws', value, signal)
  if (kind === 'tcp') return echo(value, signal)
  const response = await fetch(base + kind, {signal, redirect: 'error'})
  if (response.status !== 200) {
    await response.body?.cancel()
    throw Error('status-' + response.status)
  }
  let body = '', first, second
  const decoder = new TextDecoder()
  for await (const chunk of response.body) {
    body += decoder.decode(chunk, {stream: true})
    if (body.length > 4096) throw Error('size')
    if (body.includes('\n\n')) first ??= performance.now()
    if (body.endsWith('\n\n') && body.length >= 20) second ??= performance.now()
  }
  body += decoder.decode()
  if (kind === 'short' ? body !== 'ok' :
    response.headers.get('content-type') !== 'text/event-stream' ||
    body !== 'data: ok\n\ndata: ok\n\n' || !(second - first >= 75)) throw Error('content')
}

const start = performance.now()
const elapsed = () => Math.round(performance.now() - start)
const initial = sample()
fs.mkdirSync(out, {mode: 0o700})
const log = fs.openSync(out + '/events.jsonl', 'wx', 0o600)
const record = data => fs.writeSync(log, JSON.stringify({ms: elapsed(), ...data}) + '\n')
const lanes = ['short','stream','ws','tcp','short','stream','ws','tcp','short','short']
record({event: 'start', utc: new Date(), pid, seconds, lanes, ...initial})
let invalid = false, last = 0, failed = 0
const counts = {}
function monitor() {
  try {
    const current = sample()
    if (current.birth !== initial.birth || elapsed() - last > 15000) throw Error()
    last = elapsed()
    record({event: 'sample', ...current})
  } catch {
    invalid = true
    record({event: 'invalid-sample'})
  }
}
for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => {
  invalid = true
  record({event: 'interrupted', sig})
})
const timer = setInterval(monitor, 10000)
async function worker(kind, lane) {
  let seq = 0
  while (!invalid && elapsed() < seconds * 1000) {
    const at = elapsed()
    const signal = AbortSignal.timeout(10000)
    let result = 'ok'
    try { await request(kind, lane + '-' + (++seq), signal) }
    catch (e) {
      failed++
      result = signal.aborted ? 'timeout' :
        /^(status-\d{3}|echo|size|content)$/.test(e.message) ? e.message : 'transport'
    }
    const key = kind + '/' + result
    counts[key] = (counts[key] || 0) + 1
    record({event: 'request', lane, seq, kind, result, latencyMs: elapsed() - at})
    await sleep(Math.max(0, 1000 - (elapsed() - at)))
  }
  if (!seq) invalid = true
}
await Promise.all(lanes.map(worker))
clearInterval(timer)
monitor()
const summary = {event: 'end', utc: new Date(), durationMs: elapsed(), failed, invalid, counts}
record(summary)
fs.closeSync(log)
console.log(JSON.stringify(summary))
if (invalid || failed) process.exitCode = 1
