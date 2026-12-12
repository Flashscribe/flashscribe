//! The web console: static assets compiled into the binary, served at
//! `/flashscribe/console/`. The console signs its own S3 and admin API
//! requests in the browser, so serving the assets needs no authentication.

use http::{HeaderValue, Response};

use super::{Resp, S3Body, empty, hv};

/// URL prefix of the console.
pub const PREFIX: &str = "/flashscribe/console/";

const INDEX: &str = include_str!("../../console/index.html");
const APP: &str = include_str!("../../console/app.js");
const STYLE: &str = include_str!("../../console/style.css");

/// Brand fonts (Sora, Geist and Geist Mono, SIL Open Font License 1.1) and
/// logo files from the Flashscribe design system. They never change between
/// builds of one version, so they are cached for a day.
const STATIC: &[(&str, &[u8], &str)] = &[
    (
        "fonts/sora-latin-500-normal.woff2",
        include_bytes!("../../console/fonts/sora-latin-500-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/sora-latin-600-normal.woff2",
        include_bytes!("../../console/fonts/sora-latin-600-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/geist-sans-latin-400-normal.woff2",
        include_bytes!("../../console/fonts/geist-sans-latin-400-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/geist-sans-latin-500-normal.woff2",
        include_bytes!("../../console/fonts/geist-sans-latin-500-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/geist-sans-latin-600-normal.woff2",
        include_bytes!("../../console/fonts/geist-sans-latin-600-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/geist-mono-latin-400-normal.woff2",
        include_bytes!("../../console/fonts/geist-mono-latin-400-normal.woff2"),
        "font/woff2",
    ),
    (
        "fonts/geist-mono-latin-500-normal.woff2",
        include_bytes!("../../console/fonts/geist-mono-latin-500-normal.woff2"),
        "font/woff2",
    ),
    (
        "logo/flashscribe-wordmark.svg",
        include_bytes!("../../console/logo/flashscribe-wordmark.svg"),
        "image/svg+xml",
    ),
    (
        "logo/flashscribe-wordmark-reversed.svg",
        include_bytes!("../../console/logo/flashscribe-wordmark-reversed.svg"),
        "image/svg+xml",
    ),
    (
        "logo/flashscribe-app-icon.svg",
        include_bytes!("../../console/logo/flashscribe-app-icon.svg"),
        "image/svg+xml",
    ),
];

/// The asset at `path` (below the prefix), or `None`.
pub fn asset(path: &str) -> Option<Resp> {
    let (body, ct, cache): (&'static [u8], &str, &'static str) = match path {
        "" | "index.html" => (INDEX.as_bytes(), "text/html; charset=utf-8", "no-cache"),
        "app.js" => (APP.as_bytes(), "text/javascript; charset=utf-8", "no-cache"),
        "style.css" => (STYLE.as_bytes(), "text/css; charset=utf-8", "no-cache"),
        _ => {
            let (_, b, ct) = STATIC.iter().find(|(p, _, _)| *p == path)?;
            (*b, *ct, "public, max-age=86400")
        }
    };
    let mut r = Response::new(S3Body::Full(Some(bytes::Bytes::from_static(body))));
    let h = r.headers_mut();
    h.insert("content-type", hv(ct));
    h.insert("content-length", hv(&body.len().to_string()));
    h.insert("cache-control", HeaderValue::from_static(cache));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    );
    Some(r)
}

/// A redirect to the console.
pub fn redirect() -> Resp {
    let mut r = empty(302);
    r.headers_mut().insert("location", hv(PREFIX));
    r
}
