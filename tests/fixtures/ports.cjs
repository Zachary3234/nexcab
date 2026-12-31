"use strict";

const net = require("node:net");

function listenOn(host, port) {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => socket.end());
    server.on("error", reject);
    server.listen({ host, port }, () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function freeLoopbackPorts(count, excluded = []) {
  const reserved = [];
  const ports = [];
  const unavailable = new Set([5022, 5080, ...excluded]);
  try {
    // Hold every socket until all selections are distinct. The processes
    // under test bind the chosen non-zero ports after these sockets close.
    while (ports.length < count) {
      const { server, port } = await listenOn("127.0.0.1", 0);
      reserved.push(server);
      if (!unavailable.has(port) && (port < 50000 || port > 50999)) ports.push(port);
    }
    return ports;
  } finally {
    await Promise.all(reserved.map(closeServer));
  }
}

async function freeLoopbackPort(excluded) {
  const [port] = await freeLoopbackPorts(1, excluded);
  return port;
}

module.exports = { listenOn, closeServer, freeLoopbackPort, freeLoopbackPorts };
