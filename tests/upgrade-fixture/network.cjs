"use strict";

const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const { once } = require("node:events");

async function listen(host, port) {
  const server = net.createServer((socket) => socket.destroy());
  server.listen({ host, port, backlog: 8, ipv6Only: host.includes(":") });
  await once(server, "listening");
  return server;
}

async function main([mode, ...args]) {
  switch (mode) {
    case "port": {
      const server = await listen("127.0.0.1", 0);
      console.log(server.address().port);
      server.close();
      break;
    }
    case "listen": {
      const [host, port] = args;
      await listen(host, Number(port));
      console.log("ready");
      setTimeout(() => process.exit(), 60000);
      break;
    }
    case "hold": {
      // Launched via flock --no-fork so this PID owns the kernel lock and listeners.
      const [pidFile, readyFile, ports = "[]"] = args;
      for (const port of JSON.parse(ports)) await listen("127.0.0.1", port);
      fs.writeFileSync(pidFile, String(process.pid));
      if (readyFile) fs.writeFileSync(readyFile, "ready");
      setTimeout(() => process.exit(), readyFile ? 120000 : 60000);
      break;
    }
    case "upstream": {
      const body = "fixture-upstream-ok";
      const server = http.createServer((request, response) => {
        if (request.method !== "GET") {
          response.writeHead(501).end();
          return;
        }
        response.writeHead(200, { "Content-Type": "text/plain", "Content-Length": Buffer.byteLength(body) });
        response.end(body);
      });
      server.listen(Number(args[0]), "127.0.0.1");
      await once(server, "listening");
      break;
    }
    default:
      throw new Error(`unknown network fixture: ${mode}`);
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(error);
  process.exit(1);
});
