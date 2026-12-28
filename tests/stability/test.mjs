import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import os from 'node:os'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'

test('ten broken responses remain visible and fail the run', {timeout: 20000}, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexcab-load-'))
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}))
  const server = net.createServer(socket => {
    socket.on('error', () => {})
    socket.once('data', () => socket.end('invalid'))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const port = String(server.address().port)
  const out = path.join(dir, 'run')
  const args = [fileURLToPath(new URL('./load.mjs', import.meta.url)), String(process.pid),
    'http://127.0.0.1:' + port + '/', port, '1', out]
  const child = spawn(process.execPath, args, {stdio: ['ignore', 'ignore', 'inherit']})
  t.after(() => { if (child.exitCode === null) child.kill() })
  assert.deepEqual(await once(child, 'exit'), [1, null])
  const rows = fs.readFileSync(path.join(out, 'events.jsonl'), 'utf8').trim().split('\n').map(JSON.parse)
  const requests = rows.filter(row => row.event === 'request')
  assert.equal(requests.length, 10)
  assert.equal(new Set(requests.map(x => x.lane)).size, 10)
  assert.ok(requests.every(x => x.result !== 'ok'))
  assert.equal(rows.at(-1).invalid, false)
  assert.equal(rows.at(-1).failed, requests.length)
})
