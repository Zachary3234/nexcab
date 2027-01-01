"use strict";

// Run the reviewed test targets explicitly. A workspace-wide invocation also
// exercises transport scenarios outside the distribution validation scope.
const { spawnSync } = require("node:child_process");

const daemon = "-p nexcab-daemon";
const groups = [
  "-p nexcab-core -p nexcab-client -- --test-threads=2",
  "-p nexcab-protocol --lib admin::",
  "-p nexcab-protocol --lib cidr::tests::",
  "-p nexcab-transport --lib keys::tests::invite_token_versions_preserve_expiry_and_authenticate_canonical_source_networks -- --exact",
  `${daemon} --test enrollment_e2e restricted_invite_checks_real_peer_before_binding_and_still_allows_recovery -- --exact`,
  "-p nexcab-protocol --test admin_protocol --test directory_protocol --test service_protocol --test tcp_protocol --test websocket_protocol",
  "-p nexcab-cli -- --test-threads=2",
  `${daemon} --lib -- services::gateway:: services::invoke:: services::view:: node::status:: storage::template:: storage::snapshot:: storage::connection:: storage::scheduler:: tcp::mapping:: directory::sync:: peer::directory:: peer::session::directory_result_tests:: peer::state::tests::startup_dial_ peer::worker::revocation_lifecycle_tests::startup_dial_ --test-threads=1`,
  `${daemon} --lib -- enrollment::sql_busy_tests:: enrollment::relations::tests:: app::shutdown::tests::storage_close_uses_the_worker_completion_at_its_own_deadline app::tests::partial_reader_pool_failure_leaves_a_reopenable_database tcp::runtime::tests::malformed_mapping_snapshot_is_not_retried_as_cleanup tcp::runtime::tests::failed_cleanup_retries_and_reauthorization_allocates_a_fresh_row tcp::runtime::tests::scheduler_close_after_listener_release_cancels_cleanup_without_a_worker_failure --test-threads=1`,
  `${daemon} --lib -- app::r5_tests::slow_storage_close_finishes_cleanly_after_runtime_deadline app::r5_tests::late_runtime_release_remains_a_failure_after_storage_closes app::r5_tests::storage_close_timeout_reports_unjoined_and_restart_reads_write app::r5_tests::storage_close_delay_preserves_hanging_drain_failure app::r5_tests::probe_and_storage_delays_accumulate_unjoined_threads_and_failures --exact --test-threads=1`,
  `${daemon} --test runtime_lifecycle -- post_first_visible_listener_failure_preserves_database_config_and_log committed_database_can_reopen_with_its_private_staging_link shutdown_cannot_certify_a_clean_database_while_an_external_snapshot_survives --test-threads=1`,
  `${daemon} --test health_reports -- directory_version_change_and_revocation_hide_stale_views regrant_hides_old_health_before_first_new_report_and_rebinds_same_version regrant_after_read_does_not_resurrect_old_grant_view projection_read_error_hides_reads_and_preserves_replay_watermark authorization_read_error_hides_reads_and_preserves_replay_watermark --test-threads=1`,
  `${daemon} --test gateway_service --test directory_sync_session --test tcp_mapping_allocation -- --test-threads=1`,
  `${daemon} --lib admin:: -- --test-threads=1`,
  `${daemon} --test service_group_tree -- --test-threads=1`,
  `${daemon} --test admin_node_status --test admin_peer_addresses --test unlink_contention --test admin_ipc --test admin_ipc_local -- --test-threads=1`,
  `${daemon} --test storage_migrations --test storage_durability --test maintenance_cli --test directory_store --test directory_sync -- --test-threads=1`,
  `${daemon} --bin nexcabd -- maintenance:: tests::explicit_home_paths_with_leading_hyphens --test-threads=1`,
  "-p nexcab-gateway --lib --test gateway_auth --test http_gateway --test tcp_entry --test ws_remote_handshake --test ws_local_data_plane --test https_upstream -- --test-threads=2",
  `${daemon} --test invoke_gateway --test invoke_websocket -- --test-threads=1`,
  `${daemon} --test tcp_daemon_e2e gateway_tcp_redirect_local_and_remote_entries -- --exact`,
  `${daemon} --test tcp_daemon_e2e admin_1_5_tcp_mapping_management_commands -- --exact`,
  `${daemon} --test ws_cross_daemon_e2e -- --test-threads=1`,
  `${daemon} --test startup_publication_retry_e2e -- --test-threads=1`,
  `${daemon} --test daemon_config_e2e active_passive_nodes_interoperate_via_enrollment_address_and_reconnect_after_restart -- --exact`,
  `${daemon} --test daemon_config_e2e startup_mode_dials_once_and_uses_the_ready_session -- --exact`,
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
