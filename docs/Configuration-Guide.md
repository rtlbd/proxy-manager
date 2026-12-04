# Configuration Guide

This guide provides detailed instructions on how to configure the various components of proxy-manager.

## Table of Contents
1. [Proxy Hosts](#1-proxy-hosts)
2. [Locations & Path Routing](#2-locations--path-routing)
3. [SSL Certificates](#3-ssl-certificates)
4. [L4 Streams](#4-l4-streams)
5. [Access Control Lists](#5-access-control-lists)
6. [Environment Variables](#6-environment-variables)

## 1. Proxy Hosts
A Proxy Host is the primary way to route incoming HTTP/HTTPS traffic.

- **Domain**: The public domain name (e.g., `www.example.com`).
- **Scheme**: Choose `http` or `https` for the connection to your upstream server.
- **Forward Host**: The IP address or hostname of your internal service.
- **Forward Port**: The port your service is listening on.
- **SSL Forced**: Redirect all HTTP traffic to HTTPS automatically.
- **Advanced Config**: Optional per-host upstream overrides for `connection_timeout_ms`, `read_timeout_ms`, `write_timeout_ms`, and `max_request_body_bytes`. Blank values keep defaults.

## 2. Locations & Path Routing
You can add multiple locations to a single Proxy Host to route different paths to different services.

| Feature | Description |
| --- | --- |
| **Path** | The URL path to match (e.g., `/api`). |
| **Target** | The upstream address for this specific path. |
| **Rewrite** | If enabled, the matched path is removed from the URL before forwarding (e.g., `/api/users` -> `/users`). |
| **Advanced Config** | Optional per-location upstream overrides. Location values override the host-level values for matching requests. |

## Default upstream behavior

Unless overridden in Advanced Config, proxy-manager keeps these built-in defaults for normal HTTP proxy requests:

- `connection_timeout_ms`: `500`
- `read_timeout_ms`: `10000`
- `write_timeout_ms`: `5000`

Upgrade/WebSocket requests keep the connection timeout but do not apply upstream read/write timeouts.

## 3. SSL Certificates
We support two types of Let's Encrypt challenges:

### HTTP-01
- Requires port 80 to be open and reachable from the internet.
- Does not support wildcard domains.
- proxy-manager intercepts `/.well-known/acme-challenge/*` before host routing and HTTPS redirects.
- Challenge files are served from the dedicated Certbot webroot at `/app/data/acme-challenge/.well-known/acme-challenge/` inside the container.

### DNS-01 (Wildcard)
- Required for wildcard certificates (e.g., `*.example.com`).
- Requires a DNS Provider configuration (e.g., Cloudflare API Token).
- Validation happens via DNS TXT records.

## 4. L4 Streams
Used for non-HTTP traffic.

- **Listen Port**: The port on the proxy server.
- **Protocol**: `TCP` or `UDP`.
- **Forward Host**: The internal destination IP.
- **Forward Port**: The internal destination port.

## 5. Access Control Lists
Create an ACL to restrict access to your Proxy Hosts.

- **IP Restrictions**: Add IPs to the list and set the action to `allow` or `deny`.
- **Basic Auth**: Create users with usernames and passwords. Only authorized users can access the host.

> **Note**: If both IP restrictions and Basic Auth are used, the user must satisfy both conditions (depending on implementation, usually Basic Auth is prompt after IP whitelist check).

## 6. Environment Variables

All settings can be put in a `.env` file in the project root. Copy [`.env.example`](../.env.example) to `.env`, which documents every variable. Docker Compose reads it via `env_file`, and `cargo run` loads it automatically. Empty values count as "not set".

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_MANAGER_ADMIN_USERNAME` | `admin` | Username of the initial admin account. |
| `PROXY_MANAGER_ADMIN_PASSWORD` | `changeme` | Password of the initial admin account. A warning is logged when the default is used. |
| `JWT_SECRET` | built-in placeholder | Secret used to sign login tokens. **Always set this in production** (e.g. `openssl rand -hex 32`). |
| `ACME_CONTACT_EMAIL` (or `ACME_EMAIL`) | `admin@example.com` | Contact email used for Let's Encrypt registration. |
| `RUST_LOG` | `info` | Log level (`error`, `warn`, `info`, `debug`, `trace`) or per-module directives such as `proxy_manager=debug`. |
| `PROXY_MANAGER_TRUSTED_PROXY_IPS` (or `TRUSTED_PROXY_IPS`) | loopback only | Comma-separated IPs of reverse proxies/load balancers in front of proxy-manager whose `X-Forwarded-*` headers are trusted. |
| `PROXY_MANAGER_BLOCKED_IPS` (or `BLOCKED_IPS`) | none | Comma-separated client IPs whose connections are rejected before any HTTP processing. |
| `PROXY_MANAGER_UPSTREAM_BODY_THROTTLE_MS` | off | Delay in milliseconds applied after each chunk of an upstream response body. This slows responses down and is mainly useful for testing. |
| `PROXY_MANAGER_HTTP_PORT` | `80` | Host port for HTTP (Docker Compose port mapping only). |
| `PROXY_MANAGER_HTTPS_PORT` | `443` | Host port for HTTPS (Docker Compose port mapping only). |
| `PROXY_MANAGER_DASHBOARD_PORT` | `2030` | Host port for the dashboard/API (Docker Compose port mapping only). |

> **Initial admin only:** `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD` are used only when the database has no users yet (first start). After that, users and passwords are managed in the dashboard, and changing these values has no effect. The admin account is never recreated automatically, even if it is deleted.

> **Upgrading from an older version:** the old `PPM_` prefix is no longer read. Rename `PPM_TRUSTED_PROXY_IPS`, `PPM_BLOCKED_IPS` and `PPM_UPSTREAM_BODY_THROTTLE_MS` to their `PROXY_MANAGER_` names, otherwise those settings are ignored.

---
Next: [Deployment](Deployment.md)
