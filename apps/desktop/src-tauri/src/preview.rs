//! The `bib-preview` URI scheme streams recovered bytes (thumbnails, images,
//! PDFs, audio and video) straight from the engine to the webview without
//! base64-encoding them over IPC.
//!
//! URL shape (after `convertFileSrc`):
//!   bib-preview://localhost/file/<session>/<entry>         full content, Range supported
//!   bib-preview://localhost/thumb/<session>/<entry>?size=N  JPEG thumbnail
//! On Windows/Android the same paths are served from http://bib-preview.localhost/.

use tauri::http::{header, Request, Response, StatusCode};
use tauri::{Runtime, UriSchemeContext, UriSchemeResponder};

pub const SCHEME: &str = "bib-preview";

#[derive(Debug, PartialEq, Eq)]
pub enum PreviewRoute<'a> {
    File {
        session: &'a str,
        entry: &'a str,
    },
    Thumb {
        session: &'a str,
        entry: &'a str,
        size: u32,
    },
}

/// Parses the request path. Only the two known shapes are accepted; anything
/// else (including `..` segments) is rejected.
pub fn route<'a>(path: &'a str, query: Option<&str>) -> Option<PreviewRoute<'a>> {
    let mut parts = path.trim_start_matches('/').split('/');
    let kind = parts.next()?;
    let session = parts.next().filter(|s| !s.is_empty() && *s != "..")?;
    let entry = parts.next().filter(|s| !s.is_empty() && *s != "..")?;
    if parts.next().is_some() {
        return None;
    }
    match kind {
        "file" => Some(PreviewRoute::File { session, entry }),
        "thumb" => {
            let size = query
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("size=")))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(256)
                .clamp(32, 1024);
            Some(PreviewRoute::Thumb {
                session,
                entry,
                size,
            })
        }
        _ => None,
    }
}

fn respond(status: StatusCode, body: &'static str) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("Cross-Origin-Resource-Policy", "same-origin")
        .body(body.as_bytes().to_vec())
        .expect("static response is valid")
}

pub fn handle<R: Runtime>(
    _ctx: UriSchemeContext<'_, R>,
    request: Request<Vec<u8>>,
    responder: UriSchemeResponder,
) {
    let uri = request.uri().clone();
    // Engine reads can be slow on failing drives; never block the protocol thread.
    std::thread::spawn(move || {
        let response = match route(uri.path(), uri.query()) {
            None => respond(StatusCode::NOT_FOUND, "Unknown preview path"),
            Some(_route) => respond(
                StatusCode::NOT_IMPLEMENTED,
                "The recovery engine isn't connected in this build yet.",
            ),
        };
        responder.respond(response);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routes() {
        assert_eq!(
            route("/file/scan-1/abc", None),
            Some(PreviewRoute::File {
                session: "scan-1",
                entry: "abc"
            })
        );
        assert_eq!(
            route("/thumb/scan-1/abc", Some("size=300")),
            Some(PreviewRoute::Thumb {
                session: "scan-1",
                entry: "abc",
                size: 300
            })
        );
        assert_eq!(
            route("/thumb/s/e", Some("size=99999")),
            Some(PreviewRoute::Thumb {
                session: "s",
                entry: "e",
                size: 1024
            })
        );
        assert_eq!(route("/file/../etc", None), None);
        assert_eq!(route("/file/s/e/extra", None), None);
        assert_eq!(route("/other/s/e", None), None);
    }
}
