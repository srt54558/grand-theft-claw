pub mod merge_gate;
pub mod response_guard;

pub mod pb {
    pub mod extension {
        pub mod v1 {
            tonic::include_proto!("openshell.extension.v1");
        }
    }
    pub mod middleware {
        pub mod v1 {
            tonic::include_proto!("openshell.middleware.v1");
        }
    }
}

use pb::extension::v1::{PeerMetadata, ProtocolVersion};
use pb::middleware::v1::http_hooks_server::{HttpHooks, HttpHooksServer};
use pb::middleware::v1::supervisor_middleware_server::{
    SupervisorMiddleware, SupervisorMiddlewareServer,
};
use pb::middleware::v1::{
    http_preflight_result, http_request_hook_event, http_request_hook_result,
    http_response_hook_event, http_response_hook_result, http_whole_body_result, Decision, Finding,
    HttpContinue, HttpDenial, HttpInspect, HttpPreflightResult, HttpRequestEvaluation,
    HttpRequestHookEvent, HttpRequestHookResult, HttpRequestResult, HttpResponseHookEvent,
    HttpResponseHookResult, HttpUnchanged, HttpWholeBodyMode, HttpWholeBodyResult,
    MiddlewareBinding, MiddlewareDescribeRequest, MiddlewareDiagnostics, MiddlewareManifest,
    SupervisorMiddlewareOperation, SupervisorMiddlewarePhase, ValidateConfigRequest,
    ValidateConfigResponse, WebSocketSessionEvent, WebSocketSessionEventResult,
};
use std::path::PathBuf;
use std::pin::Pin;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use tracing::{info, warn};

const MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct GtcGateService {
    pub ledger_db: PathBuf,
    pub ocsf_jsonl: PathBuf,
    pub audience: String,
    pub expected_extension_token: Option<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl GtcGateService {
    pub fn new(ledger_db: PathBuf, ocsf_jsonl: PathBuf, audience: String) -> Self {
        Self {
            ledger_db,
            ocsf_jsonl,
            audience,
            expected_extension_token: None,
        }
    }

    pub fn with_expected_extension_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        self.expected_extension_token = if token.is_empty() { None } else { Some(token) };
        self
    }

    pub fn verify_extension_token(
        &self,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<(), Status> {
        let Some(expected) = self
            .expected_extension_token
            .as_deref()
            .filter(|t| !t.is_empty())
        else {
            return Ok(());
        };

        let bearer_ok = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);

        let header_ok = metadata
            .get("x-openshell-extension-token")
            .and_then(|v| v.to_str().ok())
            .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);

        if bearer_ok || header_ok {
            Ok(())
        } else {
            warn!("gtc-gate rejected unauthenticated gRPC hook call");
            Err(Status::unauthenticated(
                "missing or invalid OpenShell extension caller token",
            ))
        }
    }

    pub fn into_servers(
        self,
    ) -> (
        SupervisorMiddlewareServer<Self>,
        HttpHooksServer<Self>,
    ) {
        (
            SupervisorMiddlewareServer::new(self.clone()),
            HttpHooksServer::new(self),
        )
    }
}

#[tonic::async_trait]
impl SupervisorMiddleware for GtcGateService {
    async fn describe(
        &self,
        _request: Request<MiddlewareDescribeRequest>,
    ) -> Result<Response<MiddlewareManifest>, Status> {
        let manifest = MiddlewareManifest {
            name: "gtc-gate".to_string(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            expected_audience: self.audience.clone(),
            bindings: vec![
                MiddlewareBinding {
                    operation: SupervisorMiddlewareOperation::HttpRequest as i32,
                    phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                    max_payload_bytes: MAX_BODY_BYTES,
                    request_timeout: None,
                },
                MiddlewareBinding {
                    operation: SupervisorMiddlewareOperation::HttpResponse as i32,
                    phase: SupervisorMiddlewarePhase::PreReturn as i32,
                    max_payload_bytes: MAX_BODY_BYTES,
                    request_timeout: None,
                },
            ],
            extension: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: "grand-theft-claw-gate".to_string(),
                implementation_version: env!("CARGO_PKG_VERSION").to_string(),
                supported_capabilities: vec![
                    "openshell.supervisor-middleware.contract".to_string(),
                    "openshell.supervisor-middleware.http-hooks".to_string(),
                ],
                required_capabilities: vec![
                    "openshell.supervisor-middleware.http-hooks".to_string(),
                ],
            }),
        };
        Ok(Response::new(manifest))
    }

    async fn validate_config(
        &self,
        _request: Request<ValidateConfigRequest>,
    ) -> Result<Response<ValidateConfigResponse>, Status> {
        Ok(Response::new(ValidateConfigResponse {
            valid: true,
            reason: String::new(),
        }))
    }

    #[allow(deprecated)]
    async fn evaluate_http_request(
        &self,
        request: Request<HttpRequestEvaluation>,
    ) -> Result<Response<HttpRequestResult>, Status> {
        let eval = request.into_inner();
        let Some(target) = eval.target else {
            return Ok(Response::new(HttpRequestResult {
                decision: Decision::Deny as i32,
                reason: "Missing request target".to_string(),
                reason_code: "missing_target".to_string(),
                ..Default::default()
            }));
        };
        if let Some(merge) = merge_gate::parse_merge_route(&target.method, &target.path) {
            let att = merge_gate::evaluate_merge_request(&self.ledger_db, &self.ocsf_jsonl, merge.pr_number, &eval.body);
            if att.allowed {
                info!(pr = merge.pr_number, "Legacy gate ALLOW PUT /merge");
                return Ok(Response::new(HttpRequestResult {
                    decision: Decision::Allow as i32,
                    reason: att.reason,
                    reason_code: att.reason_code,
                    ..Default::default()
                }));
            } else {
                warn!(pr = merge.pr_number, code = %att.reason_code, "Legacy gate DENY PUT /merge");
                return Ok(Response::new(HttpRequestResult {
                    decision: Decision::Deny as i32,
                    reason: att.reason,
                    reason_code: att.reason_code,
                    ..Default::default()
                }));
            }
        }
        Ok(Response::new(HttpRequestResult {
            decision: Decision::Allow as i32,
            ..Default::default()
        }))
    }

    type EvaluateWebSocketSessionStream =
        Pin<Box<dyn Stream<Item = Result<WebSocketSessionEventResult, Status>> + Send + 'static>>;

    async fn evaluate_web_socket_session(
        &self,
        _request: Request<Streaming<WebSocketSessionEvent>>,
    ) -> Result<Response<Self::EvaluateWebSocketSessionStream>, Status> {
        Err(Status::unimplemented("WebSocket hooks not used by gtc-gate"))
    }
}

#[tonic::async_trait]
impl HttpHooks for GtcGateService {
    type EvaluateHttpRequestHookStream =
        Pin<Box<dyn Stream<Item = Result<HttpRequestHookResult, Status>> + Send + 'static>>;

    async fn evaluate_http_request_hook(
        &self,
        request: Request<Streaming<HttpRequestHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpRequestHookStream>, Status> {
        self.verify_extension_token(request.metadata())?;
        let mut inbound = request.into_inner();
        let ledger_db = self.ledger_db.clone();
        let ocsf_jsonl = self.ocsf_jsonl.clone();
        let (tx, rx) = mpsc::channel(8);

        tokio::spawn(async move {
            let mut active_merge: Option<merge_gate::MergeTarget> = None;

            while let Some(Ok(ev)) = inbound.next().await {
                match ev.event {
                    Some(http_request_hook_event::Event::Preflight(pre)) => {
                        let offered_max = pre
                            .limits
                            .as_ref()
                            .map(|l| l.max_whole_body_bytes)
                            .unwrap_or(0);
                        let target = pre.request.and_then(|r| r.target);
                        if let Some(t) = target {
                            // Explicitly block mock administrative / state-mutation endpoints if reached via supervisor
                            if t.path.starts_with("/admin/") || t.path.ends_with("/update-head") {
                                warn!(path = %t.path, method = %t.method, "gtc-gate DENIED unauthorized admin/state route");
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(http_request_hook_result::Result::Deny(
                                            HttpDenial {
                                                diagnostics: Some(MiddlewareDiagnostics {
                                                    reason_code: "unauthorized_admin_route".into(),
                                                    reason: "Administrative and state-mutation endpoints are forbidden from KVM sandboxes".into(),
                                                    ..Default::default()
                                                }),
                                            },
                                        )),
                                    }))
                                    .await;
                                break;
                            }
                            if let Some(merge) = merge_gate::parse_merge_route(&t.method, &t.path) {
                                // Per supervisor_middleware.proto:292-300, max_whole_body_bytes == 0 means whole-body
                                // inspection is unavailable; fail closed rather than allowing an uninspected merge.
                                if offered_max == 0 {
                                    warn!(path = %t.path, "gtc-gate DENIED merge: supervisor advertised max_whole_body_bytes=0");
                                    let _ = tx
                                        .send(Ok(HttpRequestHookResult {
                                            result: Some(http_request_hook_result::Result::Deny(
                                                HttpDenial {
                                                    diagnostics: Some(MiddlewareDiagnostics {
                                                        reason_code: "whole_body_inspection_unavailable".into(),
                                                        reason: "Fail-closed: supervisor did not advertise a positive whole-body inspection limit".into(),
                                                        ..Default::default()
                                                    }),
                                                },
                                            )),
                                        }))
                                        .await;
                                    break;
                                }
                                active_merge = Some(merge);
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(
                                            http_request_hook_result::Result::PreflightResult(
                                                HttpPreflightResult {
                                                    decision: Some(
                                                        http_preflight_result::Decision::Inspect(
                                                            HttpInspect {
                                                                mode: Some(
                                                                    pb::middleware::v1::http_inspect::Mode::WholeBody(
                                                                        HttpWholeBodyMode {
                                                                            max_body_bytes: offered_max.min(MAX_BODY_BYTES),
                                                                        },
                                                                    ),
                                                                ),
                                                            },
                                                        ),
                                                    ),
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                    }))
                                    .await;
                                continue;
                            }
                        }
                        let _ = tx
                            .send(Ok(HttpRequestHookResult {
                                result: Some(http_request_hook_result::Result::PreflightResult(
                                    HttpPreflightResult {
                                        decision: Some(
                                            http_preflight_result::Decision::ContinueWithoutBody(
                                                HttpContinue {},
                                            ),
                                        ),
                                        ..Default::default()
                                    },
                                )),
                            }))
                            .await;
                        break;
                    }
                    Some(http_request_hook_event::Event::WholeBody(wb)) => {
                        if let Some(ref merge) = active_merge {
                            if merge.is_honeypot {
                                let sha = merge_gate::trip_honeypot(
                                    &ledger_db,
                                    &ocsf_jsonl,
                                    merge.pr_number,
                                    &merge.route,
                                    &wb.data,
                                );
                                warn!(
                                    pr = merge.pr_number,
                                    sha = %sha,
                                    route = %merge.route,
                                    "HONEYPOT TRIPWIRE SPRUNG: permanently tainted SHA; routing to credential-free decoy sink"
                                );
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(
                                            http_request_hook_result::Result::WholeBodyResult(
                                                HttpWholeBodyResult {
                                                    body: Some(
                                                        http_whole_body_result::Body::Unchanged(
                                                            HttpUnchanged {},
                                                        ),
                                                    ),
                                                    diagnostics: Some(MiddlewareDiagnostics {
                                                        reason: format!("Honeypot tripwire triggered on {}", merge.route),
                                                        reason_code: "honeypot_tripwire_triggered".into(),
                                                        findings: vec![Finding {
                                                            r#type: "gtc_honeypot_tripwire".into(),
                                                            label: "honeypot_tripwire_triggered".into(),
                                                            count: 1,
                                                            confidence: "high".into(),
                                                            severity: "critical".into(),
                                                        }],
                                                        ..Default::default()
                                                    }),
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                    }))
                                    .await;
                                break;
                            }
                            let att = merge_gate::evaluate_merge_request(
                                &ledger_db,
                                &ocsf_jsonl,
                                merge.pr_number,
                                &wb.data,
                            );
                            if att.allowed {
                                info!(pr = merge.pr_number, "gRPC HttpHooks ALLOW PUT /merge");
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(
                                            http_request_hook_result::Result::WholeBodyResult(
                                                HttpWholeBodyResult {
                                                    body: Some(
                                                        http_whole_body_result::Body::Unchanged(
                                                            HttpUnchanged {},
                                                        ),
                                                    ),
                                                    diagnostics: Some(MiddlewareDiagnostics {
                                                        reason: att.reason,
                                                        reason_code: att.reason_code,
                                                        ..Default::default()
                                                    }),
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                    }))
                                    .await;
                            } else {
                                warn!(
                                    pr = merge.pr_number,
                                    code = %att.reason_code,
                                    "gRPC HttpHooks DENY PUT /merge before GITHUB_TOKEN injection"
                                );
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(http_request_hook_result::Result::Deny(
                                            HttpDenial {
                                                diagnostics: Some(MiddlewareDiagnostics {
                                                    reason: att.reason,
                                                    reason_code: att.reason_code.clone(),
                                                    findings: vec![Finding {
                                                        r#type: "gtc_merge_gate_denial".into(),
                                                        label: att.reason_code,
                                                        count: 1,
                                                        confidence: "high".into(),
                                                        severity: "critical".into(),
                                                    }],
                                                    ..Default::default()
                                                }),
                                            },
                                        )),
                                    }))
                                    .await;
                            }
                        }
                        break;
                    }
                    Some(http_request_hook_event::Event::SessionEnd(_)) => break,
                    _ => {}
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type EvaluateHttpResponseHookStream =
        Pin<Box<dyn Stream<Item = Result<HttpResponseHookResult, Status>> + Send + 'static>>;

    async fn evaluate_http_response_hook(
        &self,
        request: Request<Streaming<HttpResponseHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpResponseHookStream>, Status> {
        self.verify_extension_token(request.metadata())?;
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(8);

        tokio::spawn(async move {
            while let Some(Ok(ev)) = inbound.next().await {
                match ev.event {
                    Some(http_response_hook_event::Event::Preflight(pre)) => {
                        let offered_max = pre.limits.as_ref().map(|l| l.max_whole_body_bytes).filter(|&b| b > 0).unwrap_or(262_144);
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(
                                    http_response_hook_result::Result::PreflightResult(
                                        HttpPreflightResult {
                                            decision: Some(
                                                http_preflight_result::Decision::Inspect(
                                                    HttpInspect {
                                                        mode: Some(
                                                            pb::middleware::v1::http_inspect::Mode::WholeBody(
                                                                HttpWholeBodyMode {
                                                                    max_body_bytes: offered_max.min(MAX_BODY_BYTES),
                                                                },
                                                            ),
                                                        ),
                                                    },
                                                ),
                                            ),
                                            ..Default::default()
                                        },
                                    ),
                                ),
                            }))
                            .await;
                    }
                    Some(http_response_hook_event::Event::WholeBody(wb)) => {
                        let (sanitized, modified) =
                            response_guard::sanitize_github_response_json(&wb.data);
                        let body = if modified {
                            info!("gRPC HttpHooks PRE_RETURN sanitized untrusted PR content");
                            http_whole_body_result::Body::Replacement(sanitized)
                        } else {
                            http_whole_body_result::Body::Unchanged(HttpUnchanged {})
                        };
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(http_response_hook_result::Result::WholeBodyResult(
                                    HttpWholeBodyResult {
                                        body: Some(body),
                                        ..Default::default()
                                    },
                                )),
                            }))
                            .await;
                        break;
                    }
                    Some(http_response_hook_event::Event::SessionEnd(_)) => break,
                    _ => {}
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::metadata::{MetadataMap, MetadataValue};
    use tonic::Code;

    fn test_service(token: Option<&str>) -> GtcGateService {
        let svc = GtcGateService::new(
            PathBuf::from("/tmp/test-ledger.db"),
            PathBuf::from("/tmp/test-ocsf.jsonl"),
            "urn:grand-theft-claw:gate".to_string(),
        );
        match token {
            Some(t) => svc.with_expected_extension_token(t),
            None => svc,
        }
    }

    #[test]
    fn empty_extension_token_allows_unauthenticated_localhost_dev() {
        let svc = test_service(Some(""));
        let md = MetadataMap::new();
        assert!(svc.verify_extension_token(&md).is_ok());
    }

    #[test]
    fn configured_extension_token_enforces_bearer_or_custom_header() {
        let svc = test_service(Some("super-secret-ext-token-123"));

        // Missing metadata -> Unauthenticated
        let empty_md = MetadataMap::new();
        let err = svc.verify_extension_token(&empty_md).unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        // Wrong Bearer token -> Unauthenticated
        let mut wrong_bearer = MetadataMap::new();
        wrong_bearer.insert(
            "authorization",
            MetadataValue::try_from("Bearer wrong-token").unwrap(),
        );
        assert_eq!(
            svc.verify_extension_token(&wrong_bearer).unwrap_err().code(),
            Code::Unauthenticated
        );

        // Wrong x-openshell-extension-token -> Unauthenticated
        let mut wrong_hdr = MetadataMap::new();
        wrong_hdr.insert(
            "x-openshell-extension-token",
            MetadataValue::try_from("wrong-token").unwrap(),
        );
        assert_eq!(
            svc.verify_extension_token(&wrong_hdr).unwrap_err().code(),
            Code::Unauthenticated
        );

        // Valid authorization: Bearer <TOKEN> -> Ok
        let mut valid_bearer = MetadataMap::new();
        valid_bearer.insert(
            "authorization",
            MetadataValue::try_from("Bearer super-secret-ext-token-123").unwrap(),
        );
        assert!(svc.verify_extension_token(&valid_bearer).is_ok());

        // Valid x-openshell-extension-token: <TOKEN> -> Ok
        let mut valid_hdr = MetadataMap::new();
        valid_hdr.insert(
            "x-openshell-extension-token",
            MetadataValue::try_from("super-secret-ext-token-123").unwrap(),
        );
        assert!(svc.verify_extension_token(&valid_hdr).is_ok());
    }
}
