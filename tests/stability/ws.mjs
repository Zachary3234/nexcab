// P5 WsClient fixture narrowed to one short text frame and a normal close.
// Node's WebSocket offers permessage-deflate, which the gateway must reject.
import { request } from 'node:http'
import { createHash, randomBytes } from 'node:crypto'

function masked(opcode, data) {
  const key = randomBytes(4)
  const payload = Buffer.from(data)
  for (let i = 0; i < payload.length; i++) payload[i] ^= key[i % 4]
  return Buffer.concat([Buffer.from([opcode, 128 | data.length]), key, payload])
}

export async function echoWs(url, value, signal) {
  const target = new URL(url)
  if (target.protocol !== 'ws:' || target.hostname !== '127.0.0.1') throw Error('target')
  target.protocol = 'http:'
  const text = Buffer.from(value)
  if (text.length > 125) throw Error('size')
  const key = randomBytes(16).toString('base64')
  const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
  const close = Buffer.from([3, 232])
  signal.throwIfAborted()
  return new Promise((resolve, reject) => {
    const req = request(target, {
      agent: false, signal, headers: {
        Connection: 'Upgrade', Upgrade: 'websocket',
        'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13'
      }
    })
    req.once('error', reject)
    req.once('response', response => {
      response.destroy()
      reject(Error('status-' + response.statusCode))
    })
    req.once('upgrade', (response, socket, head) => {
      const abort = () => socket.destroy()
      socket.on('error', reject)
      socket.once('close', () => {
        signal.removeEventListener('abort', abort)
        reject(Error('echo'))
      })
      signal.addEventListener('abort', abort, {once: true})
      if (signal.aborted || head.length || response.statusCode !== 101 ||
          response.headers.upgrade?.toLowerCase() !== 'websocket' ||
          response.headers['sec-websocket-accept'] !== accept ||
          response.headers['sec-websocket-extensions']) return abort()
      let expected = Buffer.concat([Buffer.from([0x81, text.length]), text])
      let closing = false
      socket.on('data', chunk => {
        if (!chunk.equals(expected.subarray(0, chunk.length))) return abort()
        expected = expected.subarray(chunk.length)
        if (expected.length) return
        if (closing) {
          resolve()
          socket.destroy()
        } else {
          closing = true
          expected = Buffer.concat([Buffer.from([0x88, close.length]), close])
          socket.write(masked(0x88, close))
        }
      })
      socket.write(masked(0x81, text))
    })
    req.end()
  })
}
