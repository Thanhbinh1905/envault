use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, process::Stdio, sync::Arc};

use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{StatusCode as Status, header},
    response::Response,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use tokio_util::io::ReaderStream;

use crate::{Failure, Result, pairing::Server};

const MAX_REQUEST: usize = 64 * 1024 * 1024;

pub(crate) fn init(data: &Path) -> io::Result<()> {
    let repo = data.join("vault.git");
    let run = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(data)
            .arg("--git-dir=vault.git")
            .args(args)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("git {args:?}: {status}")));
        }
        Ok(())
    };
    if !repo.join("HEAD").exists() {
        run(&["init", "--quiet", "--bare", "--initial-branch=main"])?;
    }
    for (key, value) in [
        ("receive.denyNonFastForwards", "true"),
        ("receive.denyDeletes", "true"),
        ("receive.fsckObjects", "true"),
        ("receive.maxInputSize", "64m"),
    ] {
        run(&["config", key, value])?;
    }
    let hook = repo.join("hooks/pre-receive");
    fs::write(&hook, include_bytes!("pre-receive"))?;
    fs::set_permissions(hook, fs::Permissions::from_mode(0o700))
}

pub(crate) async fn serve(State(server): State<Arc<Server>>, req: Request) -> Result<Response> {
    let user = server.authenticate(req.headers())?;
    let (parts, body) = req.into_parts();
    let query = parts.uri.query().unwrap_or_default();
    if parts.uri.path().ends_with("/info/refs")
        && !matches!(
            query,
            "service=git-upload-pack" | "service=git-receive-pack"
        )
    {
        return Err(Failure(Status::NOT_FOUND));
    }
    let field = |name| {
        parts
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    };
    let body = to_bytes(body, MAX_REQUEST)
        .await
        .map_err(|_| Failure(Status::PAYLOAD_TOO_LARGE))?;
    let mut child = Command::new("git")
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", &server.data)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REMOTE_USER", user)
        .env("REQUEST_METHOD", parts.method.as_str())
        .env("PATH_INFO", parts.uri.path())
        .env("QUERY_STRING", query)
        .env("CONTENT_TYPE", field(header::CONTENT_TYPE))
        .env("HTTP_CONTENT_ENCODING", field(header::CONTENT_ENCODING))
        .env(
            "HTTP_GIT_PROTOCOL",
            field(header::HeaderName::from_static("git-protocol")),
        )
        .env("CONTENT_LENGTH", body.len().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    tokio::spawn(async move {
        let _ = input.write_all(&body).await;
    });
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut response = Response::builder();
    loop {
        let mut line = String::new();
        let end = output.read_line(&mut line).await?;
        match line.trim_end() {
            "" if end > 0 => break,
            line => {
                let (name, value) = line.split_once(':').ok_or(Failure(Status::BAD_GATEWAY))?;
                let value = value.trim_start();
                if name.eq_ignore_ascii_case("status") {
                    let (code, _) = value.split_once(' ').unwrap_or((value, ""));
                    response = response.status(
                        code.parse::<u16>()
                            .map_err(|_| Failure(Status::BAD_GATEWAY))?,
                    );
                } else {
                    response = response.header(name, value);
                }
            }
        }
    }
    let response = response
        .body(Body::from_stream(ReaderStream::new(output)))
        .map_err(|_| Failure(Status::BAD_GATEWAY))?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(response)
}
