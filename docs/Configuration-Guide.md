# Configuration Guide

This guide provides detailed instructions on how to configure the various components of proxy-manager.

## Table of Contents
1. [Proxy Hosts](#1-proxy-hosts)
2. [Locations & Path Routing](#2-locations--path-routing)
3. [SSL Certificates](#3-ssl-certificates)
4. [Forward](#4-forward)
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

## 4. Forward
The **Forward** menu has three pages: **Redirect**, **Port** and **DNS**.

### Redirect
- **Domain**: the domain to send elsewhere (e.g., `old.example.com`). It must point to this server.
- **Redirect to**: the `http://` or `https://` URL visitors go to.
- **Status code**: `301`/`308` for a permanent move, `302`/`303`/`307` for a temporary one. `307` and `308` keep the request method (a `POST` stays a `POST`).
- **Keep path**: add the request path and query to the URL. Turn it off to send everyone to exactly one page.
- A proxy host that also has a redirect keeps its other settings when you remove the redirect.

### Port
Used for non-HTTP traffic.

- **Listen Port** and **Protocol** (`TCP` or `UDP`): where proxy-manager listens. TCP and UDP on the same port are separate forwards.
- **Default destinations**: host (IP or name) and port to forward to. TCP streams can have several: **Add destination**.
- **SNI routes** (TCP only): send TLS connections to another destination by the server name the client asks for. Use `example.com` for one name or `*.example.com` for all its subdomains. When there are SNI routes, the default destination is optional: without it, connections that match no route are closed.
- **Load balancing** (TCP): with several destinations, **Fastest** sends connections to the healthy one with the lowest connect time, **Round robin** takes turns, **Failover** uses the first healthy one in the list and keeps the others as backups. Destinations that are down are tried last.
- **Health check** (TCP): opens and closes a connection to every destination every 10 s to 5 min, or **Off**. New streams start with 30 s. Turn it off for MySQL (it blocks a host after `max_connect_errors` bare connections, 100 by default) and for servers that log each connection, such as SSH; health then comes from real connections.
- **Access list**: only the IP rules of the list apply (user/password entries are for websites only).

The list shows a dot for each destination (green up, red down, grey not known yet), its average connect time and the last error, and for each stream its open and total connections and traffic. The **Check now** button (pulse icon) checks every destination now. A destination is down after 3 failures in a row and up again after 2 successes.

Example: one port for several DNS over TLS servers. Listen on `853/TCP`, route `*.bka.sh` to `10.0.0.21:853` and `dns.example.com` to `10.0.0.22:853`.

> **Note**: plain DNS clients cannot use a stream to a DoT server: port 53 speaks plain DNS and port 853 speaks TLS. Use a DNS forward for that.

### DNS
Turns this server into a DNS resolver that asks another one.

- **Listen port** and **Listen on** (`UDP + TCP`, `UDP` or `TCP`): usually `53`, `UDP + TCP`.
- **Upstream**: `DNS over TLS (DoT)`, `DNS over HTTPS (DoH)`, `DNS over UDP` or `DNS over TCP`.
- **Public resolver**: fills in Cloudflare, Google or Quad9.
- **Server** and port: the upstream's IP or name (port 853 for DoT, 53 otherwise). For DoH, the `https://` URL instead.
- **TLS name** (DoT): the name on the server's certificate. Needed when the server is an IP address (`1.1.1.1` → `cloudflare-dns.com`).
- **Add upstream**: up to 8, of any type, for example Cloudflare over DoT and Google over DoH.
- **Load balancing**: **Fastest** (default) asks the healthy upstream with the lowest answer time, **Round robin** takes turns, **Failover** uses the first healthy one. When an upstream fails or does not answer within 2 seconds, the next one is asked.
- **Health check** and **Health check name**: every upstream is asked for this name (type A) every 10 seconds by default. It must answer `NOERROR` or `NXDOMAIN` within 5 seconds.
- **Access list**: who may ask. Restrict it if the port is reachable from the internet, or anyone can use your server as an open resolver.

> **Port 53**: on many Linux servers `systemd-resolved` already listens on port 53. Stop it, or set `DNSStubListener=no` in `/etc/systemd/resolved.conf`, before adding a DNS forward on 53.

### Telegram alerts
In **Settings → Telegram alerts** (admins only):
1. In Telegram, open **@BotFather**, send `/newbot` and copy the token.
2. Send any message to your new bot, or add it to a group or channel.
3. Enter the token and the chat ID: your user ID (ask **@userinfobot**), a group ID such as `-1001234567890`, or `@channelname`. Click **Send test**, then turn on **Send alerts** and **Save**.

You get a message when a destination or upstream goes down (🔴) or comes back (🟢, with how long it was down), and when a forward cannot start. The token is stored in the database and never shown again; leave the field empty to keep it.

### Publishing the ports
With `network_mode: host`, forwards are reachable as soon as they are added, and their ports are allowed in the server's firewall (ufw, iptables or nftables) automatically when the container has `cap_add: [NET_ADMIN]`; see [Deployment → Host firewall](Deployment.md#host-firewall). The box above each forward list shows what was opened. With published ports (`ports:` in `docker-compose.yml`), publish each forward port as well, for example `"53:53/udp"` and `"53:53/tcp"`, and recreate the container. A cloud firewall (security group) is never changed: open the port there yourself.

## 5. Access Control Lists
Create an ACL to restrict access to your Proxy Hosts.

- **IP Restrictions**: Add IPs to the list and set the action to `allow` or `deny`. Each rule is one exact address (ranges are not supported). The IP rules also apply to port and DNS forwards that use the list.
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
| `PROXY_MANAGER_TELEGRAM_API_URL` | `https://api.telegram.org` | Address of the Telegram Bot API, for a self-hosted Bot API server. |
| `PROXY_MANAGER_FIREWALL` | `auto` | `auto`: allow the listening ports of running port and DNS forwards in the host firewall (needs root or `NET_ADMIN`). `off`: leave the firewall alone; rules added earlier are removed at start. |
| `PROXY_MANAGER_UPSTREAM_BODY_THROTTLE_MS` | off | Delay in milliseconds applied after each chunk of an upstream response body. This slows responses down and is mainly useful for testing. |
| `PROXY_MANAGER_HTTP_PORT` | `80` | Host port for HTTP (Docker Compose port mapping only). |
| `PROXY_MANAGER_HTTPS_PORT` | `443` | Host port for HTTPS (Docker Compose port mapping only). |
| `PROXY_MANAGER_DASHBOARD_PORT` | `2030` | Host port for the dashboard/API (Docker Compose port mapping only). |
| `PROXY_MANAGER_DNS_PORT` | `53` | Host port for DNS over TCP and UDP, mapped to 53 in the container for a DNS forward (Docker Compose port mapping only). |
| `PROXY_MANAGER_DOT_PORT` | `853` | Host port for DNS over TLS, mapped to 853/tcp in the container for a port forward (Docker Compose port mapping only). |

> **Initial admin only:** `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD` are used only when the database has no users yet (first start). After that, users and passwords are managed in the dashboard, and changing these values has no effect. The admin account is never recreated automatically, even if it is deleted.

> **Upgrading from an older version:** the old `PPM_` prefix is no longer read. Rename `PPM_TRUSTED_PROXY_IPS`, `PPM_BLOCKED_IPS` and `PPM_UPSTREAM_BODY_THROTTLE_MS` to their `PROXY_MANAGER_` names, otherwise those settings are ignored.

---
Next: [Deployment](Deployment.md)
