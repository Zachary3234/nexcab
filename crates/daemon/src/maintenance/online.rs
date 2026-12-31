//! Explicit release discovery and acquisition. No installation, ledger or daemon state.
use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Response, Uri, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use nexcab_gateway::{TrustLoader, connect_https_upstream};
use std::time::{Duration, Instant};

const REPOSITORY: &str = "Zachary3234/nexcab";
const METADATA_LIMIT: usize = 1024 * 1024;
const ARCHIVE_LIMIT: usize = 128 * 1024 * 1024;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
struct Download {
    version: String,
    expected: String,
    directory: PathBuf,
}

fn stable(value: &str) -> Result<[u64; 3]> {
    let n = version(value)?;
    if value != format!("{}.{}.{}", n[0], n[1], n[2]) {
        return Err(rejected("expected a stable X.Y.Z release"));
    }
    Ok(n)
}

fn update_available(current: &str, latest: &str) -> Result<bool> {
    // The build accepts stable or X.Y.Z-rc.N versions. Only the local version
    // may be a candidate, and the matching final release supersedes it.
    let base = current.split_once("-rc.").map_or(current, |(base, _)| base);
    Ok(match stable(latest)?.cmp(&stable(base)?) {
        std::cmp::Ordering::Equal => current != base,
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
    })
}

fn parse(args: &[OsString]) -> Result<Option<Download>> {
    let usage = || {
        error(1, "use --check or --download X.Y.Z --expected-sha256 <SHA256> [--output-dir <DIR>] [--json]").with_usage()
    };
    let mut args = args.iter();
    let command = args.next().and_then(|arg| arg.to_str());
    let download = match command {
        Some("--check") => None,
        Some("--download") => {
            let version = args.next().and_then(|arg| arg.to_str()).ok_or_else(usage)?;
            stable(version)?;
            Some(version)
        }
        _ => return Err(usage()),
    };
    let (mut json, mut expected, mut output) = (false, None, None);
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
            continue;
        }
        let value = args
            .next()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !s.starts_with("--") && *s != "-h")
            .ok_or_else(usage)?;
        match arg.to_str() {
            Some("--expected-sha256")
                if download.is_some() && expected.is_none() && is_digest(value) =>
            {
                expected = Some(value.to_ascii_lowercase());
            }
            Some("--output-dir") if download.is_some() && output.is_none() => {
                output = Some(Path::new(value))
            }
            _ => return Err(usage()),
        }
    }
    let Some(version) = download else {
        return Ok(None);
    };
    let expected = expected.ok_or_else(usage)?;
    let directory = absolute(output.unwrap_or(Path::new(".")))?;
    if !directory.ancestors().all(plain_dir) || canonical(&directory)? != directory {
        return Err(rejected(
            "choose an existing download directory without links",
        ));
    }
    Ok(Some(Download {
        version: version.into(),
        expected,
        directory,
    }))
}

fn filename(version: &str) -> String {
    let platform = if cfg!(windows) {
        "windows-x86_64.zip"
    } else {
        "linux-x86_64.tar.gz"
    };
    format!("nexcab-{version}-{platform}")
}

struct Release {
    version: String,
    url: Uri,
    size: usize,
}

fn release(data: &[u8], requested: Option<&str>) -> Result<Release> {
    let invalid = || rejected("missing or invalid stable release for this platform");
    let info: Value = serde_json::from_slice(data).map_err(|_| invalid())?;
    let version = info["tag_name"]
        .as_str()
        .and_then(|s| s.strip_prefix('v'))
        .ok_or_else(invalid)?;
    stable(version)?;
    if info["draft"] != false
        || info["prerelease"] != false
        || requested.is_some_and(|v| v != version)
    {
        return Err(invalid());
    }
    let name = filename(version);
    let url = format!("https://github.com/{REPOSITORY}/releases/download/v{version}/{name}");
    let mut assets = info["assets"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .filter(|asset| asset["name"] == name);
    let asset = assets.next().ok_or_else(invalid)?;
    if assets.next().is_some()
        || asset["state"] != "uploaded"
        || asset["browser_download_url"] != url
    {
        return Err(invalid());
    }
    let size = asset["size"]
        .as_u64()
        .filter(|v| (1..=ARCHIVE_LIMIT as u64).contains(v))
        .ok_or_else(invalid)? as usize;
    Ok(Release {
        version: version.into(),
        url: url.parse().map_err(|_| invalid())?,
        size,
    })
}

fn redirect(headers: &hyper::HeaderMap) -> Result<Uri> {
    let invalid = || rejected("unexpected release asset redirect");
    let mut locations = headers.get_all("location").iter();
    let target = locations
        .next()
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.contains('#'))
        .and_then(|s| s.parse::<Uri>().ok())
        .ok_or_else(invalid)?;
    if locations.next().is_some()
        || target.scheme_str() != Some("https")
        || !matches!(
            target.authority().map(|v| v.as_str()),
            Some(
                "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        )
    {
        return Err(invalid());
    }
    Ok(target)
}

async fn get(uri: &Uri, trust: &TrustLoader, deadline: Instant) -> Result<Response<Incoming>> {
    let host = uri.host().ok_or_else(|| rejected("invalid release host"))?;
    let failure = || rejected("release HTTPS request failed");
    let tls = connect_https_upstream(
        host,
        443,
        trust,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    )
    .await
    .map_err(|_| failure())?;
    let (mut send, connection) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|_| failure())?;
    // Each command owns one short-lived runtime. It cancels all drivers on exit.
    tokio::spawn(connection);
    let req = Request::get(uri.path_and_query().ok_or_else(failure)?.as_str())
        .header("Host", host)
        .header("User-Agent", concat!("NexCab/", env!("CARGO_PKG_VERSION")))
        .header(
            "Accept",
            if host == "api.github.com" {
                "application/vnd.github+json"
            } else {
                "application/octet-stream"
            },
        )
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| failure())?;
    send.send_request(req).await.map_err(|_| failure())
}

async fn read<B: hyper::body::Body<Data = Bytes> + Unpin>(
    response: Response<B>,
    limit: usize,
) -> Result<Vec<u8>> {
    if response.status() != 200 {
        return Err(rejected(format!(
            "release request failed (HTTP {})",
            response.status().as_u16()
        )));
    }
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame
            .map_err(|_| rejected("release transfer interrupted"))?
            .into_data()
        {
            if chunk.len() > limit - data.len() {
                return Err(rejected("release response exceeds size limit"));
            }
            data.extend_from_slice(&chunk);
        }
    }
    Ok(data)
}

async fn fetch<B: hyper::body::Body<Data = Bytes> + Unpin>(
    requested: Option<&str>,
    mut request: impl AsyncFnMut(&Uri) -> Result<Response<B>>,
) -> Result<(Release, Option<Vec<u8>>)> {
    let selector = requested.map_or_else(|| "latest".into(), |v| format!("tags/v{v}"));
    let api = format!("https://api.github.com/repos/{REPOSITORY}/releases/{selector}")
        .parse()
        .map_err(|_| rejected("invalid release selector"))?;
    let metadata = read(request(&api).await?, METADATA_LIMIT).await?;
    let release = release(&metadata, requested)?;
    if requested.is_none() {
        return Ok((release, None));
    }
    let mut response = request(&release.url).await?;
    if matches!(response.status().as_u16(), 302 | 303 | 307) {
        let target = redirect(response.headers())?;
        response = request(&target).await?;
    }
    let bytes = read(response, release.size).await?;
    if bytes.len() != release.size {
        return Err(rejected("incomplete release archive"));
    }
    Ok((release, Some(bytes)))
}

fn save(download: &Download, bytes: &[u8]) -> Result<PathBuf> {
    archive::verify_release(bytes, &download.expected, &download.version)?;
    let target = download.directory.join(filename(&download.version));
    let mut file = tempfile::NamedTempFile::new_in(&download.directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(&target).map_err(|e| {
        rejected(format!(
            "cannot publish download without overwriting: {}",
            e.error
        ))
    })?;
    Ok(target)
}

pub(super) fn run(args: &[OsString], report: &mut Value) -> Result<u8> {
    if !cfg!(all(
        target_arch = "x86_64",
        any(target_os = "linux", windows)
    )) {
        return Err(rejected("no native release for this platform"));
    }
    let download = parse(args)?;
    let requested = download.as_ref().map(|d| d.version.as_str());
    report["mode"] = json!(if requested.is_some() {
        "download"
    } else {
        "check"
    });
    if let Some(d) = &download
        && exists(&d.directory.join(filename(&d.version)))
    {
        return Err(rejected("download target already exists"));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let deadline = Instant::now() + NETWORK_TIMEOUT;
        let trust = TrustLoader::new();
        tokio::time::timeout_at(
            deadline.into(),
            fetch(requested, async |uri| get(uri, &trust, deadline).await),
        )
        .await
    });
    rt.shutdown_background();
    let (release, body) = result.map_err(|_| rejected("release request timed out"))??;
    report["version"] = json!(release.version);
    report["asset"] = json!(filename(&release.version));
    if let Some(download) = download {
        let path = save(
            &download,
            &body.ok_or_else(|| rejected("missing release body"))?,
        )?;
        report["archive"] = json!(path);
        report["sha256"] = json!(download.expected);
        report["message"] = json!(format!(
            "verified {}. Extract it and use the target package for offline upgrade.",
            path.display()
        ));
    } else {
        let current = env!("CARGO_PKG_VERSION");
        let newer = update_available(current, &release.version)?;
        report["current_version"] = json!(current);
        report["update_available"] = json!(newer);
        report["message"] = json!(format!(
            "current {current}, latest {} ({})",
            release.version,
            if newer {
                "update available"
            } else {
                "no newer release"
            }
        ));
    }
    Ok(0)
}

#[cfg(test)]
mod tests;
