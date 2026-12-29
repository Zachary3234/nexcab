// Optional real TCP mapping and connection limits for the Linux smoke test.
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { setTimeout as sleep } from 'node:timers/promises'

export function sockets(pid) {
  const root = `/proc/${pid}`, owned = new Set()
  for (const fd of fs.readdirSync(root + '/fd')) {
    try { owned.add(fs.readlinkSync(root + '/fd/' + fd)) }
    catch (e) { if (e.code !== 'ENOENT') throw e }
  }
  return fs.readFileSync(root + '/net/tcp', 'utf8').trim().split('\n').slice(1)
    .map(line => line.trim().split(/\s+/)).filter(row => owned.has(`socket:[${row[9]}]`))
}
function resources(pid) {
  const proc = `/proc/${pid}`, stat = fs.readFileSync(proc + '/stat', 'utf8').split(') ').at(-1).split(' ')
  return {pid, fds: fs.readdirSync(proc + '/fd').length,
    rss_kib: +stat[21] * +execFileSync('getconf', ['PAGESIZE']) / 1024,
    threads: +stat[17], cpu_ticks: +stat[11] + +stat[12]}
}
function listeners(pid) {
  return new Set(sockets(pid).filter(row => row[3] === '0A' && row[1].startsWith('0100007F:'))
    .map(row => parseInt(row[1].split(':')[1], 16)))
}
const difference = (a, b) => new Set([...a].filter(x => !b.has(x)))
export async function staircase(owner, client, root, port, pid, identity, record, wait) {
  const group = path.join(root, 'idle.toml'), initial = listeners(pid)
  const ready = count => { const current = listeners(pid); return [...initial].every(x => current.has(x)) && difference(current, initial).size === count }
  async function sample(count) {
    try { await wait(() => ready(count), 'idle listeners', 45) }
    finally { record('listeners', {requested: count, actual: difference(listeners(pid), initial).size, ...resources(pid)}) }
    await sleep(1000)
    let active
    try { active = (await client('service', 'list')).split(/\r?\n/).filter(line => line.includes(' entry_id=idle') && line.includes(' state=active ')) }
    catch (e) {
      if (e.name !== 'OverflowError' || count !== 500) throw e
      record('list_rejected', {reason: 'response_too_large', count}); active = new Set()
      for (let i = 0; i < count; i++) {
        const entry = `idle${i}`, output = await client('service', 'show', `${identity}:${entry}`)
        const fields = Object.fromEntries(output.trim().split(/\r?\n/).map(line => { const i = line.indexOf(': '); return [line.slice(0, i), line.slice(i + 2)] }))
        if (fields.entry_id !== entry || fields.source_node_id !== identity || fields.state !== 'active') throw Error('incorrect individual mapping')
        active.add(+fields.assigned_port)
      }
      const ports = difference(listeners(pid), initial)
      if (active.size !== ports.size || [...active].some(x => !ports.has(x))) throw Error('mapping ports disagree with owned sockets')
    }
    if ((active.size ?? active.length) !== count || !ready(count)) throw Error('inconsistent active mappings')
    record('idle', {count, ...resources(pid)})
  }
  await sample(0)
  for (const count of [100, 500]) {
    fs.writeFileSync(group, 'visibility = "shared"\n' + Array.from({length: count}, (_, i) => `[[entries]]\nid = "idle${i}"\nendpoint_type = "tcp_port"\nupstream = "127.0.0.1:${port}"\n`).join(''))
    await owner('service', count === 100 ? 'add' : 'update', group); await sample(count)
  }
  await owner('service', 'remove', 'idle'); await sample(0)
}
export function connect(port, timeout = 3000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({host: '127.0.0.1', port, allowHalfOpen: true})
    socket.setTimeout(timeout, () => socket.destroy(Object.assign(Error('timeout'), {code: 'ETIMEDOUT'})))
    socket.once('error', reject)
    socket.once('connect', () => {
      socket.removeListener('error', reject)
      socket.on('error', e => { socket.lastError = e })
      resolve(socket)
    })
  })
}
export function receive(socket) {
  return new Promise((resolve, reject) => {
    const cleanup = () => { socket.off('readable', ready); socket.off('end', ready); socket.off('close', ready); socket.off('error', ready) }
    const ready = () => {
      const data = socket.read()
      if (data !== null) { cleanup(); resolve(data); return }
      if (socket.lastError) { cleanup(); reject(socket.lastError); return }
      if (socket.readableEnded || socket.destroyed) { cleanup(); resolve(Buffer.alloc(0)) }
    }
    socket.on('readable', ready); socket.once('end', ready); socket.once('close', ready); socket.once('error', ready)
    ready()
  })
}
export async function limits(port, record, wait) {
  const live = []
  try {
    for (let i = 0; i < 16; i++) {
      const conn = await connect(port); live.push(conn); conn.write('x')
      if (!(await receive(conn)).equals(Buffer.from('x'))) throw Error('premature TCP refusal')
      if (i >= 14) record('accepted', {concurrent: live.length})
    }
    const extra = await connect(port)
    try { extra.write('x'); if ((await receive(extra)).length) throw Error('TCP service limit exceeded') }
    catch (e) { if (e.code !== 'ECONNRESET') throw e } finally { extra.destroy() }
    for (const conn of live) { conn.write('y'); if (!(await receive(conn)).equals(Buffer.from('y'))) throw Error('in-flight TCP lost during rejection') }
    record('rejected', {concurrent: 17})
  } finally { for (const conn of live) conn.destroy() }
  await wait(async () => {
    let conn
    try {
      conn = await connect(port); conn.end('z')
      return (await receive(conn)).equals(Buffer.from('z')) && (await receive(conn)).length === 0
    } catch (e) {
      if (!['ENOTCONN', 'EPIPE', 'ECONNRESET'].includes(e.code)) throw e
      record('release_pending', {errno: e.errno}); return false
    } finally { conn?.destroy() }
  }, 'TCP half close after limit')
  record('recovered', {half_close: true})
}
