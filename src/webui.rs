
//! 内嵌前端构建产物（对齐 Go server.go serveUI：assets 长缓存、SPA 回退 index.html、API 路径不拦截）。
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use include_dir::{include_dir, Dir};
use std::sync::Arc;

static WEB_DIST: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web/dist");

fn mime_for(path: &str) -> &'static str {
    if path.ends_with(".html") { "text/html; charset=utf-8" }
    else if path.ends_with(".js") { "application/javascript; charset=utf-8" }
    else if path.ends_with(".css") { "text/css; charset=utf-8" }
    else if path.ends_with(".svg") { "image/svg+xml" }
    else if path.ends_with(".png") { "image/png" }
    else if path.ends_with(".ico") { "image/x-icon" }
    else if path.ends_with(".json") { "application/json; charset=utf-8" }
    else if path.ends_with(".woff2") { "font/woff2" }
    else { "application/octet-stream" }
}

pub fn lookup_response(rel: &str) -> Option<(Vec<u8>, &'static str, &'static str)> {
    let clean = if rel.is_empty() { "index.html" } else { rel.trim_start_matches('/') };
    if clean.contains("..") { return None; }
    if let Some(f) = WEB_DIST.get_file(clean) {
        let cache = if clean.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
        return Some((f.contents().to_vec(), mime_for(clean), cache));
    }
    let idx = WEB_DIST.get_file("index.html")?;
    Some((idx.contents().to_vec(), "text/html; charset=utf-8", "no-cache"))
}

pub async fn fallback(State(app): State<Arc<crate::admin::AppState>>, req: Request) -> Response {
    let mut path = req.uri().path().to_string();
    if !app.base_path.is_empty() {
        if path == app.base_path { path = "/".into(); }
        else if let Some(rest) = path.strip_prefix(&format!("{}/", app.base_path)) { path = format!("/{}", rest); }
    }
    if path.starts_with("/api/") || path.contains("/api/v1/") {
        return (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"error":"接口不存在"}))).into_response();
    }
    match lookup_response(path.trim_start_matches('/')) {
        Some((bytes, mime, cache)) => {
            let mut r = Response::new(Body::from(bytes));
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            r
        }
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_index_and_assets_and_spa() {
        let (idx, mime, cache) = super::lookup_response("").unwrap();
        assert!(std::str::from_utf8(&idx).unwrap().contains("id=\"app\""));
        assert!(mime.starts_with("text/html") && cache == "no-cache");
        assert_eq!(super::lookup_response("sites").unwrap().0, idx);
        let js_path = std::str::from_utf8(&idx).unwrap().split("assets/").nth(1).unwrap().split('"').next().unwrap().to_string();
        let (_, js_mime, js_cache) = super::lookup_response(&format!("assets/{}", js_path)).unwrap();
        assert!(js_mime.contains("javascript") && js_cache.contains("immutable"));
    }
}
