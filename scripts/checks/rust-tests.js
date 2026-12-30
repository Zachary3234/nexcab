"use strict";

// Run the reviewed test targets explicitly. A workspace-wide invocation also
// exercises transport scenarios outside the distribution validation scope.
const { spawnSync } = require("node:child_process");

const daemon = "-p nexcab-daemon";
const groups = [
  "-p nexcab-core -p nexcab-client -- --test-threads=2",
  "-p nexcab-protocol --lib admin::",
  "-p nexcab-protocol --test admin_protocol --test directory_protocol --test service_protocol --test tcp_protocol --test websocket_protocol",
  "-p nexcab-cli -- --test-threads=2",
  `${daemon} --lib -- services::gateway:: services::invoke:: services::view:: node::status:: storage::template:: storage::snapshot:: storage::scheduler:: tcp::mapping:: directory::sync:: peer::directory:: --test-threads=1`,
  `${daemon} --test gateway_service --test directory_sync_session --test tcp_mapping_allocation -- --test-threads=1`,
  `${daemon} --lib admin:: -- --test-threads=1`,
  `${daemon} --test admin_node_status --test admin_peer_addresses --test unlink_contention --test admin_ipc --test admin_ipc_local -- --test-threads=1`,
  `${daemon} --test storage_migrations --test storage_durability --test maintenance_cli --test directory_store --test directory_sync -- --test-threads=1`,
  `${daemon} --bin nexcabd maintenance:: -- --test-threads=1`,
  "-p nexcab-gateway --lib --test gateway_auth --test http_gateway --test tcp_entry --test ws_remote_handshake --test ws_local_data_plane --test https_upstream -- --test-threads=2",
  `${daemon} --test invoke_gateway --test invoke_websocket -- --test-threads=1`,
  `${daemon} --test tcp_daemon_e2e gateway_tcp_redirect_local_and_remote_entries -- --exact`,
  `${daemon} --test tcp_daemon_e2e admin_1_5_tcp_mapping_management_commands -- --exact`,
  `${daemon} --test ws_cross_daemon_e2e -- --test-threads=1`,
  `${daemon} --test startup_publication_retry_e2e -- --test-threads=1`,
  `${daemon} --test daemon_config_e2e active_passive_nodes_interoperate_via_enrollment_address_and_reconnect_after_restart -- --exact`,
];

function main(args) {
  if (args.length && (args.length !== 1 || args[0] !== "--offline")) {
    console.error("Usage: node scripts/checks/rust-tests.js [--offline]");
    return 2;
  }
  for (const group of groups) {
    const argv = ["test", "--locked", ...args, ...group.split(" ")];
    console.log(`cargo ${argv.join(" ")}`);
    const result = spawnSync("cargo", argv, { stdio: "inherit" });
    if (result.error) throw result.error;
    if (result.status !== 0) return result.status ?? 1;
  }
  return 0;
}

module.exports = { groups };
if (require.main === module) process.exitCode = main(process.argv.slice(2));
