//! Conversion from core service models to management protocol views and
//! pre-commit query-response size validation.

use nexcab_core::{EndpointType, HealthCheck, RouteSnapshot, ServiceGroup, Visibility};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminResponse, AdminResponseBody, ServiceEndpointType,
    ServiceEntryView, ServiceGroupView, ServiceHealthCheck, ServiceVisibility, encode_response,
};
use nexcab_protocol::frame::MAX_ADMIN_FRAME_BYTES;

use super::ServiceError;

pub(crate) fn group_view(group: &ServiceGroup) -> ServiceGroupView {
    ServiceGroupView {
        group_id: group.group_id.clone(),
        name: group.name.clone(),
        visibility: visibility_to_protocol(group.visibility),
        enabled: group.enabled,
        health_check: group.health_check.as_ref().map(health_check_to_protocol),
        entries: group
            .entries
            .iter()
            .map(|entry| ServiceEntryView {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                endpoint_type: endpoint_type_to_protocol(entry.endpoint_type),
                endpoint: entry.endpoint.clone(),
                upstream: entry.upstream.display().to_owned(),
                visibility: visibility_to_protocol(entry.effective_visibility(group)),
                auth: entry.auth,
                health_check: entry
                    .effective_health_check(group)
                    .map(health_check_to_protocol),
            })
            .collect(),
    }
}

pub(crate) fn groups_views(snapshot: &RouteSnapshot) -> Vec<ServiceGroupView> {
    snapshot.groups().iter().map(group_view).collect()
}

/// Validates that the aggregate list response and every single-group show
/// response for `snapshot` fit in one bounded administration frame.
///
/// This runs on the complete candidate snapshot before any file persistence, so
/// an accepted commit is always queryable with the current protocol encoding.
/// Startup loading checks only these query responses; commits additionally
/// measure every closed notification variant before persisting.
pub(crate) fn validate_snapshot_query_responses(
    snapshot: &RouteSnapshot,
) -> Result<(), ServiceError> {
    for group in snapshot.groups() {
        let show = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::ServiceShow {
                snapshot_version: snapshot.version(),
                group: group_view(group),
            },
        };
        check_encoded_response("service_show", Some(&group.group_id), &show)?;
    }

    let list = AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::ServiceList {
            snapshot_version: snapshot.version(),
            groups: groups_views(snapshot),
        },
    };
    check_encoded_response("service_list", None, &list)?;
    Ok(())
}

/// Validates the joint response set for a mutating service commit.
///
/// Before any file persistence the candidate snapshot must keep the list and
/// every show response within the frame limit, and every closed
/// `service_changed` notification variant (`enqueued`, `queue_full`,
/// `receiver_closed`) must also fit. The worst variant is measured from the
/// same candidate snapshot; only `enqueued` asserts a queued notification,
/// while the other variants still retain the committed snapshot.
pub(crate) fn validate_snapshot_commit_responses(
    snapshot: &RouteSnapshot,
) -> Result<(), ServiceError> {
    validate_snapshot_query_responses(snapshot)?;
    for notification in [
        nexcab_protocol::admin::NotificationStatus::Enqueued,
        nexcab_protocol::admin::NotificationStatus::QueueFull,
        nexcab_protocol::admin::NotificationStatus::ReceiverClosed,
    ] {
        let changed = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::ServiceChanged {
                snapshot_version: snapshot.version(),
                notification,
            },
        };
        check_encoded_response("service_changed", None, &changed)?;
    }
    Ok(())
}

fn check_encoded_response(
    response: &'static str,
    group_id: Option<&str>,
    message: &AdminResponse,
) -> Result<(), ServiceError> {
    let encoded = encode_response(message).map_err(|error| ServiceError::EncodeFailed {
        message: error.to_string(),
    })?;
    if encoded.len() > MAX_ADMIN_FRAME_BYTES {
        return Err(ServiceError::ResponseTooLarge {
            response,
            group_id: group_id.map(str::to_owned),
            bytes: encoded.len(),
            limit: MAX_ADMIN_FRAME_BYTES,
        });
    }
    Ok(())
}

fn visibility_to_protocol(visibility: Visibility) -> ServiceVisibility {
    match visibility {
        Visibility::Local => ServiceVisibility::Local,
        Visibility::Shared => ServiceVisibility::Shared,
    }
}

fn endpoint_type_to_protocol(endpoint_type: EndpointType) -> ServiceEndpointType {
    match endpoint_type {
        EndpointType::HttpPath => ServiceEndpointType::HttpPath,
        EndpointType::TcpPort => ServiceEndpointType::TcpPort,
    }
}

fn health_check_to_protocol(health_check: &HealthCheck) -> ServiceHealthCheck {
    match health_check {
        HealthCheck::Http { path } => ServiceHealthCheck::Http { path: path.clone() },
        HealthCheck::Tcp { port, payload } => ServiceHealthCheck::Tcp {
            port: *port,
            payload: payload.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use nexcab_core::{
        EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility,
    };
    use nexcab_protocol::admin::{
        ADMIN_PROTOCOL_VERSION, AdminResponse, AdminResponseBody, encode_response,
    };
    use nexcab_protocol::frame::MAX_ADMIN_FRAME_BYTES;

    use super::{group_view, validate_snapshot_query_responses};

    fn group_with_entries(group_id: &str, total: usize, last_extra: usize) -> ServiceGroup {
        let mut entries = Vec::with_capacity(total);
        for index in 0..total {
            let endpoint = if index + 1 == total {
                format!("/{group_id}/{index}/{}", "x".repeat(290 + last_extra))
            } else {
                format!("/{group_id}/{index}")
            };
            entries.push(ServiceEntry {
                ws: None,
                entry_id: format!("{group_id}-entry-{index}"),
                name: format!("name-{index}"),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some(endpoint),
                upstream: Upstream::parse(
                    "http://127.0.0.1:8080/",
                    EndpointType::HttpPath,
                    "entry",
                )
                .expect("valid upstream"),
                visibility: None,
                auth: false,
                health_check: None,
            });
        }
        ServiceGroup {
            group_id: group_id.to_owned(),
            name: "Group".to_owned(),
            visibility: Visibility::Local,
            enabled: true,
            health_check: None,
            entries,
        }
    }

    fn show_size(snapshot: &RouteSnapshot, group_id: &str) -> usize {
        let response = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::ServiceShow {
                snapshot_version: snapshot.version(),
                group: group_view(snapshot.group(group_id).expect("group")),
            },
        };
        encode_response(&response).expect("encode show").len()
    }

    fn list_size(snapshot: &RouteSnapshot) -> usize {
        let response = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::ServiceList {
                snapshot_version: snapshot.version(),
                groups: snapshot.groups().iter().map(group_view).collect(),
            },
        };
        encode_response(&response).expect("encode list").len()
    }

    fn find_group_for_target(
        group_id: &str,
        target: usize,
        measure: impl Fn(&RouteSnapshot) -> usize,
    ) -> ServiceGroup {
        let mut total = 1usize;
        loop {
            let snapshot = RouteSnapshot::build(1, vec![group_with_entries(group_id, total, 0)])
                .expect("valid snapshot");
            let size = measure(&snapshot);
            assert!(size <= target, "baseline overshot target");
            let next = RouteSnapshot::build(1, vec![group_with_entries(group_id, total + 1, 0)])
                .expect("valid snapshot");
            let next_size = measure(&next);
            if next_size > target {
                let extra = target - size;
                let candidate =
                    RouteSnapshot::build(1, vec![group_with_entries(group_id, total, extra)])
                        .expect("valid padded snapshot");
                assert_eq!(measure(&candidate), target);
                return group_with_entries(group_id, total, extra);
            }
            total += 1;
        }
    }

    #[test]
    fn show_response_at_frame_limit_is_bounded_by_show_and_list_checks() {
        // A single group's list response is two bytes larger than its show
        // response; both are validated independently.
        let at_limit_group = find_group_for_target("show", MAX_ADMIN_FRAME_BYTES, |snapshot| {
            show_size(snapshot, "show")
        });
        let at_limit = RouteSnapshot::build(1, vec![at_limit_group.clone()]).expect("valid");
        assert_eq!(show_size(&at_limit, "show"), MAX_ADMIN_FRAME_BYTES);
        assert_eq!(list_size(&at_limit), MAX_ADMIN_FRAME_BYTES + 2);
        let error =
            validate_snapshot_query_responses(&at_limit).expect_err("aggregate list exceeds limit");
        assert!(matches!(
            error,
            super::ServiceError::ResponseTooLarge {
                response: "service_list",
                ..
            }
        ));

        let mut over_group = at_limit_group;
        let last = over_group.entries.last_mut().expect("entry");
        last.endpoint.as_mut().expect("endpoint").push('y');
        let over = RouteSnapshot::build(1, vec![over_group]).expect("valid");
        assert_eq!(show_size(&over, "show"), MAX_ADMIN_FRAME_BYTES + 1);
        let error = validate_snapshot_query_responses(&over).expect_err("over show limit");
        assert!(matches!(
            error,
            super::ServiceError::ResponseTooLarge {
                response: "service_show",
                bytes,
                limit,
                ..
            } if bytes == MAX_ADMIN_FRAME_BYTES + 1 && limit == MAX_ADMIN_FRAME_BYTES
        ));
    }

    #[test]
    fn list_response_at_frame_limit_is_accepted_and_one_byte_more_rejected() {
        let at_limit_group = find_group_for_target("list", MAX_ADMIN_FRAME_BYTES, list_size);
        let at_limit = RouteSnapshot::build(1, vec![at_limit_group.clone()]).expect("valid");
        assert_eq!(list_size(&at_limit), MAX_ADMIN_FRAME_BYTES);
        assert_eq!(show_size(&at_limit, "list"), MAX_ADMIN_FRAME_BYTES - 2);
        assert!(validate_snapshot_query_responses(&at_limit).is_ok());

        let mut over_group = at_limit_group;
        let last = over_group.entries.last_mut().expect("entry");
        last.endpoint.as_mut().expect("endpoint").push('y');
        let over = RouteSnapshot::build(1, vec![over_group]).expect("valid");
        assert_eq!(list_size(&over), MAX_ADMIN_FRAME_BYTES + 1);
        let error = validate_snapshot_query_responses(&over).expect_err("over list limit");
        assert!(matches!(
            error,
            super::ServiceError::ResponseTooLarge {
                response: "service_list",
                bytes,
                limit,
                ..
            } if bytes == MAX_ADMIN_FRAME_BYTES + 1 && limit == MAX_ADMIN_FRAME_BYTES
        ));
    }

    #[test]
    fn aggregate_list_can_exceed_limit_while_each_show_fits() {
        let group_a = find_group_for_target("a", MAX_ADMIN_FRAME_BYTES - 2000, |snapshot| {
            show_size(snapshot, "a")
        });
        let group_b = find_group_for_target("b", MAX_ADMIN_FRAME_BYTES - 2000, |snapshot| {
            show_size(snapshot, "b")
        });
        let snapshot = RouteSnapshot::build(1, vec![group_a, group_b]).expect("valid");
        assert!(show_size(&snapshot, "a") <= MAX_ADMIN_FRAME_BYTES);
        assert!(show_size(&snapshot, "b") <= MAX_ADMIN_FRAME_BYTES);
        assert!(list_size(&snapshot) > MAX_ADMIN_FRAME_BYTES);
        let error = validate_snapshot_query_responses(&snapshot).expect_err("list too large");
        assert!(matches!(
            error,
            super::ServiceError::ResponseTooLarge {
                response: "service_list",
                ..
            }
        ));
    }

    #[test]
    fn commit_measurement_covers_every_closed_notification_variant() {
        use nexcab_protocol::admin::NotificationStatus;

        let snapshot =
            RouteSnapshot::build(1, vec![group_with_entries("g", 1, 0)]).expect("valid snapshot");
        super::validate_snapshot_commit_responses(&snapshot)
            .expect("small snapshot fits list, shows and all notification variants");
        let mut sizes = Vec::new();
        for notification in [
            NotificationStatus::Enqueued,
            NotificationStatus::QueueFull,
            NotificationStatus::ReceiverClosed,
        ] {
            let response = AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::ServiceChanged {
                    snapshot_version: snapshot.version(),
                    notification,
                },
            };
            sizes.push(encode_response(&response).expect("encode changed").len());
        }
        assert_eq!(sizes.len(), 3);
        assert!(sizes.iter().all(|&size| size <= MAX_ADMIN_FRAME_BYTES));
        assert!(
            sizes[2] > sizes[0] && sizes[2] > sizes[1],
            "receiver_closed is the longest closed variant: {sizes:?}"
        );
    }
}
