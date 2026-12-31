use super::*;
use http_body_util::Full;

#[test]
fn checks_stable_releases_against_the_local_candidate() {
    assert!(update_available("0.2.0-rc.1", "0.2.0").unwrap());
    assert!(!update_available("0.2.0-rc.1", "0.1.9").unwrap());
    assert!(!update_available("0.2.0", "0.2.0").unwrap());
    assert!(update_available("0.2.0", "0.10.0").unwrap());
    assert!(update_available("0.2.0", "0.3.0-rc.1").is_err());
}

fn metadata(size: usize) -> Value {
    let name = filename("0.1.0");
    json!({
        "tag_name":"v0.1.0","draft":false,"prerelease":false,
        "assets":[{"name":name,"state":"uploaded","size":size,
            "browser_download_url":format!("https://github.com/{REPOSITORY}/releases/download/v0.1.0/{name}")}]
    })
}

#[tokio::test]
async fn checks_only_metadata_and_downloads_the_specified_verified_release() {
    let data = archive::tests::release_fixture("release");
    let info = metadata(data.len()).to_string();
    let (latest, bytes) = fetch(None, async |uri| {
        assert_eq!(
            uri,
            "https://api.github.com/repos/Zachary3234/nexcab/releases/latest"
        );
        Ok(Response::new(Full::new(Bytes::from(info.clone()))))
    })
    .await
    .unwrap();
    assert_eq!(latest.version, "0.1.0");
    assert!(bytes.is_none());

    let mut calls = 0;
    let (_, body) = fetch(Some("0.1.0"), async |uri| {
        calls += 1;
        Ok(match calls {
            1 => {
                assert_eq!(uri.path(), "/repos/Zachary3234/nexcab/releases/tags/v0.1.0");
                Response::new(Full::new(Bytes::from(info.clone())))
            }
            2 => {
                assert_eq!(uri, &latest.url);
                Response::builder()
                    .status(302)
                    .header(
                        "location",
                        "https://release-assets.githubusercontent.com/test?key=a%2Fb",
                    )
                    .body(Full::default())
                    .unwrap()
            }
            3 => {
                assert_eq!(uri.path_and_query().unwrap().as_str(), "/test?key=a%2Fb");
                Response::new(Full::new(Bytes::copy_from_slice(&data)))
            }
            _ => panic!("unexpected retry"),
        })
    })
    .await
    .unwrap();
    assert_eq!(calls, 3);
    let body = body.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut task = Download {
        directory: dir.path().into(),
        version: latest.version,
        expected: sha256(&data),
    };
    let mut invalid = body.clone();
    invalid.push(0);
    assert!(
        save(&task, &invalid)
            .unwrap_err()
            .message
            .contains("SHA-256")
    );
    task.version = "0.1.1".into();
    assert!(save(&task, &body).is_err());
    task.version = "0.1.0".into();
    let dev = archive::tests::release_fixture("dev");
    task.expected = sha256(&dev);
    assert!(save(&task, &dev).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    task.expected = sha256(&body);
    let path = save(&task, &body).unwrap();
    assert_eq!(fs::read(&path).unwrap(), data);
    fs::write(&path, "existing").unwrap();
    assert!(save(&task, &body).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn transfer_failures_never_retry_or_report_partial_success() {
    for status in [200, 403, 404, 500] {
        let mut calls = 0;
        let result = fetch(Some("0.1.0"), async |_| {
            calls += 1;
            if calls == 1 {
                return Ok(Response::new(Full::new(Bytes::from(
                    metadata(5).to_string(),
                ))));
            }
            Ok(Response::builder()
                .status(status)
                .body(Full::new(Bytes::from_static(b"part")))
                .unwrap())
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 2);
    }
    assert!(
        read(Response::new(Full::new(Bytes::from_static(b"ab"))), 1)
            .await
            .is_err()
    );
}

#[test]
fn refuses_stale_releases_wrong_assets_and_unsafe_redirects() {
    for bad in [
        "1.2",
        "1.2.3-rc.1",
        "01.0.0",
        "1.2.3/other",
        "v1.2.3",
        "1.0.3\n",
    ] {
        assert!(stable(bad).is_err());
    }
    let mut duplicate = metadata(1);
    let asset = duplicate["assets"][0].clone();
    duplicate["assets"].as_array_mut().unwrap().push(asset);
    for (key, value) in [
        ("draft", json!(true)),
        ("prerelease", json!(true)),
        ("tag_name", json!("v0.1.1")),
        ("assets", duplicate["assets"].clone()),
    ] {
        let mut info = metadata(1);
        info[key] = value;
        assert!(release(info.to_string().as_bytes(), Some("0.1.0")).is_err());
    }
    for (key, value) in [
        ("size", json!(0)),
        ("size", json!(ARCHIVE_LIMIT + 1)),
        ("state", json!("new")),
        ("browser_download_url", json!("https://example.org/other")),
    ] {
        let mut info = metadata(1);
        info["assets"][0][key] = value;
        assert!(release(info.to_string().as_bytes(), None).is_err());
    }
    for url in [
        "http://objects.githubusercontent.com/x",
        "https://objects.githubusercontent.com:8443/x",
        "https://user@objects.githubusercontent.com/x",
        "https://objects.githubusercontent.com.example.org/x",
        "/relative",
    ] {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("location", url.parse().unwrap());
        assert!(redirect(&headers).is_err());
    }
}

#[test]
fn download_cannot_trigger_an_offline_operation() {
    let args = |s: &str| s.split_whitespace().map(OsString::from).collect::<Vec<_>>();
    for invalid in [
        "--check --archive foo",
        "--check --recover",
        "--check --json --json",
        "--download",
        "--download 1.2.3",
        "--download 1.2.3 --expected-sha256 bad",
        "--check --output-dir x",
    ] {
        assert!(parse(&args(invalid)).is_err(), "{invalid}");
    }
    assert!(parse(&args("--check --json")).unwrap().is_none());
    let digest = "D".repeat(64);
    let download = parse(&args(&format!(
        "--download 1.2.3 --expected-sha256 {digest} --json"
    )))
    .unwrap()
    .unwrap();
    for option in ["--help", "-h"] {
        let error = parse(&args(&format!(
            "--download 1.2.3 --expected-sha256 {digest} --output-dir {option}"
        )))
        .unwrap_err();
        assert_eq!(error.code, 1);
        assert!(error.show_usage);
    }
    assert_eq!(download.expected, digest.to_lowercase());
    assert_eq!(download.version, "1.2.3");
}
