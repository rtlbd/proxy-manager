use super::{FilterResult, ProxyCtx, ProxyFilter};
use crate::constants;
use crate::proxy::routing::redirect_url;
use async_trait::async_trait;
use pingora::http::ResponseHeader;
use pingora::prelude::*;

pub struct RedirectFilter;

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
