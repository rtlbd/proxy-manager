use super::{FilterResult, ProxyCtx, ProxyFilter};
use crate::constants;
use async_trait::async_trait;
use pingora::http::ResponseHeader;
use pingora::prelude::*;

pub struct RedirectFilter;

/// The `Location` for a redirect: the target URL, followed by the request path
/// and query when `keep_path` is set.
fn redirect_url(target: &str, keep_path: bool, path: &str, query: Option<&str>) -> String {
    if !keep_path {
        return target.to_string();
    }
    let base = if target.ends_with('/') && path.starts_with('/') {
        &target[..target.len() - 1]
    } else {
        target
    };
    let query = query.map(|q| format!("?{q}")).unwrap_or_default();
    format!("{base}{path}{query}")
}

#[async_trait]
impl ProxyFilter for RedirectFilter {
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut ProxyCtx,
    ) -> Result<FilterResult> {
        if let Some(host_config) = &ctx.host_config
            && let Some(redirect_target) = &host_config.redirect_to
        {
            let status = host_config.redirect_status;
            let uri = &session.req_header().uri;
            let new_url = redirect_url(
                redirect_target,
                host_config.redirect_keep_path,
                uri.path(),
                uri.query(),
            );
            let mut header = match ResponseHeader::build(status, Some(4)) {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!(
                        "Failed to build redirect response header for {}: {}",
                        ctx.host,
                        e
                    );
                    let _ = session.respond_error(constants::http::INTERNAL_ERROR).await;
                    return Ok(FilterResult::Handled);
                }
            };
            if let Err(e) = header.insert_header("Location", new_url.clone()) {
                tracing::error!("Failed to insert Location header for {}: {}", ctx.host, e);
                let _ = session.respond_error(constants::http::INTERNAL_ERROR).await;
                return Ok(FilterResult::Handled);
            }
            if let Err(e) = header.insert_header("Content-Length", "0") {
                tracing::error!(
                    "Failed to insert Content-Length header for {}: {}",
                    ctx.host,
                    e
                );
                let _ = session.respond_error(constants::http::INTERNAL_ERROR).await;
                return Ok(FilterResult::Handled);
            }

            session
                .write_response_header(Box::new(header), true)
                .await?;
            return Ok(FilterResult::Handled);
        }
        Ok(FilterResult::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::redirect_url;

    #[test]
    fn keeps_path_and_query() {
        assert_eq!(
            redirect_url("https://new.example", true, "/a/b", Some("x=1")),
            "https://new.example/a/b?x=1"
        );
        assert_eq!(
            redirect_url("https://new.example/", true, "/a", None),
            "https://new.example/a"
        );
    }

    #[test]
    fn fixed_target() {
        assert_eq!(
            redirect_url("https://new.example/landing", false, "/a/b", Some("x=1")),
            "https://new.example/landing"
        );
    }
}
