// Validate directional access on the original loopback SSH connection.
import fs from 'node:fs'
import path from 'node:path'
import { sockets, connect, receive } from './ladder.mjs'

function session(pid, port) {
  const remote = `0100007F:${port.toString(16).toUpperCase().padStart(4, '0')}`
  const matches = sockets(pid).filter(row => row[2] === remote && row[3] === '01')
  if (matches.length !== 1) throw Error('expected exactly one established peer connection')
  return matches[0][9]
}
const ok = ([status, body]) => status === 200 && body.equals(Buffer.from('ok'))
export async function exercise(owner, client, root, web, record, wait, get, field, pin) {
  const {cli: ownerCli, node, gateway: ownerGateway, identity} = owner
  const {cli, gateway, mapping, identity: caller, pid} = client
  const reverse = path.join(root, 'reverse.toml')
  fs.writeFileSync(reverse, `visibility = "shared"\n[[entries]]\nid = "reverse"\nendpoint_type = "http_path"\nendpoint = "/reverse/"\nupstream = "http://127.0.0.1:${web}/"\n`)
  await cli('service', 'add', reverse)
  const target = `/node:${identity}/api/probe/short`, back = `/node:${caller}/api/reverse/short`
  await wait(async () => ok(await get(ownerGateway, back)), 'reverse call')
  const original = session(pid, node); record('bidirectional', {socket_inode: original})
  await ownerCli('service', 'disable', 'smoke')
  await wait(async () => [403, 404].includes((await get(gateway, target))[0]), 'directory removal')
  await ownerCli('service', 'enable', 'smoke')
  await wait(async () => ok(await get(gateway, target)), 'directory recovery'); record('directory_recovered')
  await wait(async () => (await cli('service', 'list')).includes(`entry_id=echo assigned_port=${mapping} mode=auto state=active`), 'TCP mapping recovery')
  const conn = await connect(mapping, 5000)
  try {
    conn.write('x'); if (!(await receive(conn)).equals(Buffer.from('x'))) throw Error('TCP not active before revocation')
    await ownerCli('node', 'revoke', caller, '--direction', 'inbound')
    const returned = performance.now(), first = (await get(gateway, target))[0]
    record('first_after_revoke', {http: first})
    if (![403, 404].includes(first)) throw Error('new request not rejected')
    conn.setTimeout(Math.max(1, 6000 - (performance.now() - returned)), () => conn.destroy(Object.assign(Error('timeout'), {code: 'ETIMEDOUT'})))
    try { if ((await receive(conn)).length) throw Error('unexpected data after revocation') }
    catch (e) { if (e.code !== 'ECONNRESET') throw e }
    const elapsed = (performance.now() - returned) / 1000; record('tcp_closed', {after_cli_seconds: elapsed})
    if (elapsed > 6) throw Error('external TCP close was late')
  } finally { conn.destroy() }
  const denied = (await get(gateway, target))[0]
  if (![403, 404].includes(denied) || !ok(await get(ownerGateway, back))) throw Error(`directional denial or reverse call failed (${denied})`)
  if (session(pid, node) !== original) throw Error('peer session replaced during revocation')
  record('revoked', {http: denied, reverse: 200, socket_inode: original})
  const token = field(await ownerCli('node', 'invite', '--mode', 'outbound', '--ttl', '120'), 'token')
  const joined = await cli('node', 'join', `127.0.0.1:${node}`, '--token', token, '--pin', pin), state = field(joined, 'state')
  record('renewal', {state}); if (state !== 'committed') throw Error('renewal did not commit')
  let previous
  await wait(async () => {
    const response = await get(gateway, target), code = response[0]
    if (code !== previous) { record('renewal_http', {status: code, mapped: (await cli('service', 'list')).includes('entry_id=echo ')}); previous = code }
    return ok(response)
  }, 'renewed HTTP access', 45)
  await wait(async () => (await cli('service', 'list')).includes('entry_id=echo '), 'renewed TCP projection')
  const assigned = await cli('service', 'list', `${identity}:echo`)
  if (field(assigned, 'state') !== 'active' || field(assigned, 'mode') !== 'auto') throw Error('renewed TCP mapping not active')
  const port = +field(assigned, 'assigned_port'), restored = await connect(port, 5000)
  try { restored.write('y'); if (!(await receive(restored)).equals(Buffer.from('y'))) throw Error('TCP not restored') } finally { restored.destroy() }
  if (session(pid, node) !== original) throw Error('peer session replaced during renewal')
  record('reauthorized', {port, socket_inode: original})
}
