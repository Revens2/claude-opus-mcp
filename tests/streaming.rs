//! Lot C (fiabilisation 2026-09-30) : relais POST en flux + filtre `tools/list`.
//!
//! * un `tools/call` dont l'amont repond en SSE est relaye morceau par
//!   morceau (le premier evenement arrive avant la fin du flux) ;
//! * `x-request-id` entrant est relaye vers l'amont (correlation `rid=`) ;
//! * `tools/list` reste bufferise et filtre selon les scopes, meme en SSE ;
//! * amont injoignable : 502 dont le corps porte la nature (`connect`).

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt;
use tower::ServiceExt;

use claude_opus_mcp::{build_router, post_streamable, ServiceConfig, READ_SCOPE, WRITE_SCOPE};

const TOOLS_SSE: &str = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"opus_health\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"opus_think\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"opus_session\",\"inputSchema\":{\"type\":\"object\"}}]}}\r\n\r\n";

fn oauth_cfg() -> mcp_auth::oauth::OAuthConfig {
    mcp_auth::oauth::OAuthConfig {
        issuer: "https://mymcps.duckdns.org/oauth/claude-opus".to_string(),
        resource_url: claude_opus_mcp::RESOURCE_URL.to_string(),
        resource_name: claude_opus_mcp::RESOURCE_NAME.to_string(),
        default_scope: READ_SCOPE.to_string(),
        valid_scopes: vec![READ_SCOPE.to_string(), WRITE_SCOPE.to_string()],
        extra_submit_scopes: vec![WRITE_SCOPE.to_string()],
        consent_hash: String::new(),
        static_client_id: claude_opus_mcp::STATIC_CLIENT_ID.to_string(),
    }
}

fn app(upstream: String, scopes: &[&str]) -> axum::Router {
    build_router(ServiceConfig {
        upstream,
        static_token: "x".repeat(32),
        static_token_scopes: scopes.iter().map(|s| s.to_string()).collect(),
        oauth: oauth_cfg(),
        max_body_bytes: 1024 * 1024,
    })
    .unwrap()
}

/// Amont simule : SSE en deux morceaux espaces de `gap` (le 1er tout de suite).
/// Verifie aussi le relais de `x-request-id` quand `rid_attendu` est fourni.
async fn mock_sse(first: &'static str, second: &'static str, gap: Duration) -> String {
    let mock = axum::Router::new().route(
        "/mcp",
        axum::routing::post(move |req: axum::extract::Request| async move {
            let rid = req
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();
            let chunks = futures_util::stream::unfold(0u8, move |i| {
                let rid = rid.clone();
                async move {
                    match i {
                        0 => Some((Ok::<_, std::io::Error>(first.to_string()), 1)),
                        1 => {
                            tokio::time::sleep(gap).await;
                            Some((Ok(second.replace("RID", &rid)), 2))
                        }
                        _ => None,
                    }
                }
            });
            (
                StatusCode::OK,
                [
                    ("content-type", "text/event-stream"),
                    ("cache-control", "no-store"),
                ],
                Body::from_stream(chunks),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
    format!("http://127.0.0.1:{}", addr.port())
}

fn post(body: &'static str, rid: Option<&str>) -> Request<Body> {
    let mut b = Request::post("/mcp")
        .header("authorization", format!("Bearer {}", "x".repeat(32)))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(r) = rid {
        b = b.header("x-request-id", r);
    }
    b.body(Body::from(body)).unwrap()
}

#[test]
fn methodes_relayables_en_flux() {
    assert!(post_streamable(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"opus_think"}}"#
    ));
    assert!(post_streamable(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#
    ));
    assert!(!post_streamable(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#
    ));
    assert!(!post_streamable(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#));
    assert!(!post_streamable(
        br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]"#
    ));
    assert!(!post_streamable(b"pas du json"));
}

#[tokio::test]
async fn tools_call_sse_relaye_avant_la_fin_du_flux() {
    let gap = Duration::from_millis(1500);
    let up = mock_sse(
        ": ping - 2026-09-30\r\n\r\n",
        "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"rid\":\"RID\"}}\r\n\r\n",
        gap,
    )
    .await;
    let app = app(up, &[READ_SCOPE, WRITE_SCOPE]);
    let t0 = Instant::now();
    let res = app
        .oneshot(post(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"opus_health","arguments":{}}}"#,
            Some("rid-fiab-123"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"]
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    let mut stream = res.into_body().into_data_stream();
    let first = stream.next().await.unwrap().unwrap();
    let t_first = t0.elapsed();
    assert!(String::from_utf8_lossy(&first).starts_with(": ping"));
    assert!(
        t_first < Duration::from_millis(1000),
        "premier octet trop tard ({t_first:?}) : reponse bufferisee"
    );
    let mut rest = Vec::new();
    while let Some(c) = stream.next().await {
        rest.extend_from_slice(&c.unwrap());
    }
    assert!(t0.elapsed() >= gap, "flux termine avant le second morceau");
    let rest = String::from_utf8(rest).unwrap();
    assert!(
        rest.contains("\"rid\":\"rid-fiab-123\""),
        "x-request-id non relaye : {rest}"
    );
}

#[tokio::test]
async fn x_request_id_invalide_non_relaye() {
    let up = mock_sse(
        "",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"rid\":\"RID\"}}\r\n\r\n",
        Duration::from_millis(10),
    )
    .await;
    let res = app(up, &[READ_SCOPE, WRITE_SCOPE])
        .oneshot(post(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"opus_health"}}"#,
            Some("a b;c"),
        ))
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("\"rid\":\"-\""));
}

async fn tools_list_names(scopes: &[&str]) -> Vec<String> {
    // SSE en deux morceaux : la ligne data arrive apres un ping (chemin bufferise).
    let up = mock_sse(": ping\r\n\r\n", TOOLS_SSE, Duration::from_millis(300)).await;
    let res = app(up, scopes)
        .oneshot(post(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    let data = text
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("ligne data absente");
    let v: serde_json::Value = serde_json::from_str(data.trim_end_matches('\r')).unwrap();
    let mut names: Vec<String> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn tools_list_sse_reste_filtre_par_scopes() {
    assert_eq!(tools_list_names(&[READ_SCOPE]).await, vec!["opus_health"]);
    assert_eq!(
        tools_list_names(&[READ_SCOPE, WRITE_SCOPE]).await,
        vec!["opus_health", "opus_session", "opus_think"]
    );
}

#[tokio::test]
async fn amont_injoignable_502_avec_nature() {
    let res = app("http://127.0.0.1:9".to_string(), &[READ_SCOPE, WRITE_SCOPE])
        .oneshot(post(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"opus_health"}}"#,
            Some("rid-502"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        v["error"]["message"].as_str().unwrap().contains("connect"),
        "nature absente : {v}"
    );
}
