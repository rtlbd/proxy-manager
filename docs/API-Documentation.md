# API Documentation

The proxy-manager provides a RESTful API on port 2030. All requests (except login) require a JWT token in the `Authorization` header.

## Base URL
`http://<your-server-ip>:2030/api`

## Authentication

### `POST /login`
Authenticates a user and returns a JWT.

**Request Body:**
```json
{
  "username": "admin",
  "password": "changeme"
}
```

**Response:**
```json
{
  "token": "eyJhbG..."
}
```

---

## Proxy Hosts

### `GET /hosts`
List all proxy hosts.

Each host object now includes these optional advanced upstream fields:

- `connection_timeout_ms`
- `read_timeout_ms`
- `write_timeout_ms`
- `max_request_body_bytes`

Location objects returned inside `locations` include the same four optional fields.

**Response Example:**
```json
[
  {
    "domain": "example.com",
    "target": "127.0.0.1:3000",
    "scheme": "http",
    "ssl_forced": true,
    "verify_ssl": true,
    "connection_timeout_ms": null,
    "read_timeout_ms": 60000,
    "write_timeout_ms": null,
    "max_request_body_bytes": 10485760,
    "locations": [
      {
        "path": "/api",
        "target": "127.0.0.1:4000",
        "scheme": "http",
        "rewrite": false,
        "verify_ssl": true,
        "connection_timeout_ms": null,
        "read_timeout_ms": 90000,
        "write_timeout_ms": null,
        "max_request_body_bytes": null
      }
    ]
  }
]
```

### `POST /hosts`
Add a new proxy host.

**Request Body:**
```json
{
  "domain": "example.com",
  "target": "127.0.0.1:3000",
  "scheme": "http",
  "ssl_forced": true,
  "connection_timeout_ms": 500,
  "read_timeout_ms": 10000,
  "write_timeout_ms": 5000,
  "max_request_body_bytes": 10485760
}
```

All four advanced fields are optional. When omitted or set to `null`, proxy-manager keeps the built-in defaults.

**Redirects.** A host can send every visitor to another URL instead of proxying (the dashboard's **Forward → Redirect** page). Leave `target` empty for a redirect-only domain:

```json
{
  "domain": "old.example.com",
  "target": "",
  "scheme": "http",
  "redirect_to": "https://new.example.com",
  "redirect_status": 301,
  "redirect_keep_path": true
}
```

- `redirect_to`: an `http://` or `https://` URL. `null` turns the redirect off.
- `redirect_status`: `301`, `302`, `303`, `307` or `308` (default `301`).
- `redirect_keep_path`: when `true` (the default), the request path and query are added to the URL (`/a?b=1` goes to `https://new.example.com/a?b=1`). When `false`, every request goes to exactly `redirect_to`. Leaving it out keeps the saved value.

Let's Encrypt HTTP-01 challenges (`/.well-known/acme-challenge/*`) are answered before the redirect, so a redirect-only domain can still get a certificate.

### `DELETE /hosts/{domain}`
Delete a proxy host.

### `POST /hosts/{domain}/locations`
Add or replace a location for a proxy host.

**Request Body:**
```json
{
  "path": "/api",
  "target": "127.0.0.1:4000",
  "scheme": "http",
  "rewrite": false,
  "verify_ssl": true,
  "connection_timeout_ms": 500,
  "read_timeout_ms": 90000,
  "write_timeout_ms": 5000,
  "max_request_body_bytes": 10485760
}
```

The same four advanced fields are optional here as well. When omitted or set to `null`, the location inherits the host-level value first, then proxy-manager falls back to the built-in defaults.

### `DELETE /hosts/{domain}/locations?path=/api`
Delete a location from a proxy host.

---

## SSL Certificates

### `GET /certs`
List all managed certificates.

### `POST /certs`
Request a new certificate via Let's Encrypt.

---

## Port forwarding (streams)

Forward a TCP or UDP port to one or more addresses. A TCP port can also be routed by the TLS server name (SNI) the client sends, without decrypting anything. TCP and UDP on the same port number are separate streams.

Listing is open to every logged-in user; adding, deleting and checking needs the `operator` or `admin` role.

### `GET /streams`
List all streams with their live status, the health of each destination and traffic counters.

```json
[
  {
    "id": 1,
    "listen_port": 3306,
    "protocol": "tcp",
    "forward_host": "10.0.0.20",
    "forward_port": 3306,
    "targets": [
      {
        "host": "10.0.0.20", "port": 3306,
        "health": {
          "state": "up", "latency_ms": 0.8, "last_check": 1764900000, "last_ok": 1764900000,
          "last_error": null, "since": 1764890000, "requests": 120, "failures": 0
        }
      },
      { "host": "10.0.0.21", "port": 3306, "health": { "state": "down", "last_error": "Connection refused (os error 111)", "...": "..." } }
    ],
    "sni_routes": [],
    "balance": "failover",
    "health_check_secs": 0,
    "access_list_id": null,
    "status": "running",
    "error": null,
    "stats": {
      "active": 3, "total": 120, "failed": 0,
      "bytes_in": 81234, "bytes_out": 9123456,
      "last_at": 1764900010, "last_reply": null
    }
  }
]
```

- `status` is `running`, `error` (with the reason in `error`) or `stopped`.
- `health` is `null` while the stream is not running. `state` is `unknown` (nothing known yet), `up` or `down`. A destination is marked down after 3 failures in a row (health checks or client connections) and up again after 2 successes. `latency_ms` is the average connect time; `requests` and `failures` count client connections. Times are Unix seconds.
- `stats` counts since the stream started: open and total connections (UDP: client sessions), connections that reached no destination (`failed`), bytes from clients (`bytes_in`) and to clients (`bytes_out`). For UDP, `last_reply` is when the destination last sent something back.
- `forward_host`/`forward_port`, and the same fields in each SNI route, repeat the first destination for older clients.

### `POST /streams`
Add a stream, or replace the stream on the same port and protocol.

**Request Body:**
```json
{
  "listen_port": 853,
  "protocol": "tcp",
  "targets": [
    { "host": "10.0.0.20", "port": 853 },
    { "host": "10.0.0.23", "port": 853 }
  ],
  "sni_routes": [
    { "pattern": "*.bka.sh", "targets": [{ "host": "10.0.0.21", "port": 853 }, { "host": "10.0.0.24", "port": 853 }] },
    { "pattern": "dns.example.com", "targets": [{ "host": "10.0.0.22", "port": 853 }] }
  ],
  "balance": "fastest",
  "health_check_secs": 30,
  "access_list_id": null
}
```

- `protocol`: `tcp` (default) or `udp`.
- `targets`: the default destinations, at most 16. Optional when `sni_routes` is given: connections that match no route are then closed. A UDP stream has exactly one destination. The older form `"forward_host": "10.0.0.20", "forward_port": 853` (one destination) is still accepted.
- `sni_routes` (TCP only): `pattern` is an exact name (`dns.example.com`) or a wildcard (`*.example.com`, which matches any subdomain at any depth but not `example.com` itself). Exact names win over wildcards, and a longer wildcard wins over a shorter one. Names are compared without regard to case. Each route has its own `targets` (or the older `forward_host`/`forward_port`).
- `balance` (TCP): how connections are shared among healthy destinations: `fastest` (default; lowest average connect time), `round_robin` (in turn) or `failover` (the first healthy one in the list). Destinations that are down are tried last. When a destination does not accept the connection, the next one is tried (3 seconds each, 10 for the last).
- `health_check_secs` (TCP): open and close a TCP connection to every destination this often: `0` (off) or 5 to 3600. Left out, an existing stream keeps its setting and a new one has no checks. Without checks, health comes from real client connections. Turn checks off for servers that log or block bare connections, such as MySQL (`max_connect_errors`) or SSH.
- `access_list_id`: only the IP rules of the access list apply (first matching rule wins; any `allow` rule refuses addresses that are not listed). The global `PROXY_MANAGER_BLOCKED_IPS` also applies.

The port is opened before anything is saved. If it cannot be opened (for example because another program uses it), the request fails with `400` and the reason, and the old stream on that port keeps running. Ports 2030/tcp, 8080/tcp and 443/tcp are refused because proxy-manager uses them, and so is a port that a DNS forward already uses.

TCP connections are closed after 10 minutes without traffic; UDP sessions after 60 seconds.

### `POST /streams/{port}/{protocol}/check`
Check every destination of a running TCP stream now; returns the stream as in `GET /streams`.

### `DELETE /streams/{port}`
Delete the TCP and UDP streams on a port.

### `DELETE /streams/{port}/{protocol}`
Delete only the `tcp` or `udp` stream on a port.

---

## DNS forwarding

Answer DNS queries on a port of this server by asking other resolvers. Clients send ordinary DNS (UDP or TCP); each upstream can be plain DNS over UDP or TCP, DNS over TLS (DoT) or DNS over HTTPS (DoH).

### `GET /dns-forwards`
List all DNS forwards with the status of each listener and the health of each upstream.

```json
[
  {
    "id": 1,
    "listen_port": 53,
    "listen_protocol": "both",
    "upstreams": [
      {
        "upstream_type": "dot", "upstream": "1.1.1.1", "upstream_port": 853,
        "tls_name": "cloudflare-dns.com", "label": "tls://1.1.1.1:853 (cloudflare-dns.com)",
        "health": { "state": "up", "latency_ms": 12.4, "last_check": 1764900000, "...": "..." }
      },
      {
        "upstream_type": "doh", "upstream": "https://dns.google/dns-query", "upstream_port": null,
        "tls_name": null, "label": "https://dns.google/dns-query",
        "health": { "state": "up", "latency_ms": 18.9, "...": "..." }
      }
    ],
    "balance": "fastest",
    "health_check_name": "example.com",
    "health_check_secs": 10,
    "upstream_type": "dot",
    "upstream": "1.1.1.1",
    "upstream_port": 853,
    "tls_name": "cloudflare-dns.com",
    "access_list_id": null,
    "listeners": [
      { "protocol": "udp", "status": "running", "error": null },
      { "protocol": "tcp", "status": "running", "error": null }
    ]
  }
]
```

`health` works as for streams; `latency_ms` is the average answer time, and `requests`/`failures` count client queries. `upstream_type`, `upstream`, `upstream_port` and `tls_name` at the top repeat the first upstream for older clients.

### `POST /dns-forwards`
Add a DNS forward, or replace the one on the same port.

**Request Body:**
```json
{
  "listen_port": 53,
  "listen_protocol": "both",
  "upstreams": [
    { "upstream_type": "dot", "upstream": "1.1.1.1", "upstream_port": 853, "tls_name": "cloudflare-dns.com" },
    { "upstream_type": "doh", "upstream": "https://dns.google/dns-query" }
  ],
  "balance": "fastest",
  "health_check_name": "example.com",
  "health_check_secs": 10,
  "access_list_id": null
}
```

- `listen_protocol`: `udp`, `tcp` or `both` (default). `both` is best: clients retry over TCP when an answer is too big for UDP.
- `upstreams`: 1 to 8, each with:
  - `upstream_type`: `udp`, `tcp`, `dot` or `doh`.
  - `upstream`: a host name or IP address; for `doh`, the full `https://` URL (for example `https://dns.google/dns-query`).
  - `upstream_port`: optional; defaults to 53, or 853 for DoT. Not used for DoH (put the port in the URL).
  - `tls_name` (DoT only): the name on the server's certificate. Defaults to `upstream`. Needed when `upstream` is an IP address, for example `1.1.1.1` with `cloudflare-dns.com`.

  The older form with `upstream_type`, `upstream`, `upstream_port` and `tls_name` at the top (one upstream) is still accepted.
- `balance`: `fastest` (default; the healthy upstream with the lowest average answer time), `round_robin` or `failover` (the first healthy one in the list).
- `health_check_secs`: how often every upstream is sent a real query: `0` (off) or 5 to 3600. Left out, an existing forward keeps its setting and a new one is checked every 10 seconds.
- `health_check_name`: the name the health check asks for (type A); default `example.com`. The upstream must answer `NOERROR` or `NXDOMAIN` within 5 seconds; any other answer (such as `SERVFAIL` or `REFUSED`), no answer or an error is a failure.
- `access_list_id`: as for streams.

Each query goes to the best healthy upstream first. If it fails, answers `SERVFAIL` or `REFUSED`, or does not answer within 2 seconds while other upstreams remain, the next one is asked, all within 5 seconds. When none answers better, the client gets the first `SERVFAIL`/`REFUSED` answer, or `SERVFAIL` when there was none. `REFUSED` and errors count against an upstream; `SERVFAIL` and a slow answer do not (the domain itself may be broken or slow), but health checks count both.

Certificates are always verified for DoT and DoH. Answers that are too big for the client's UDP limit (512 bytes, or the EDNS size it announces) are sent truncated, so the client retries over TCP.

### `POST /dns-forwards/{port}/check`
Check every upstream of a running DNS forward now; returns the forward as in `GET /dns-forwards`.

### `DELETE /dns-forwards/{port}`
Delete the DNS forward on a port.

---

## Host firewall

The listening ports of running streams and DNS forwards are allowed in the server's firewall (see [Deployment → Host firewall](Deployment.md#host-firewall)).

### `GET /firewall`
Any logged-in user. The result of the last check (made after every change and every 30 seconds):

```json
{
  "mode": "auto",
  "state": "ok",
  "message": null,
  "layers": [
    { "kind": "ufw", "chain": "iptables-nft ufw-user-input", "ports": ["53/tcp", "53/udp", "853/tcp"] }
  ],
  "ports": ["53/tcp", "53/udp", "853/tcp"],
  "checked_at": 1764939600
}
```

- `mode`: `auto` or `off` (`PROXY_MANAGER_FIREWALL`).
- `state`: `pending` (not checked yet), `ok`, `unavailable` (the firewall cannot be read, e.g. without `NET_ADMIN`; see `message`), `error` (a change failed; see `message`) or `off`.
- `layers`: the chains rules are put in (`kind` is `ufw`, `iptables` or `nftables`) and the ports allowed there. Empty with `ok`: nothing on the server blocks incoming connections.
- `ports`: the ports that should be open (the running listeners).

### `POST /firewall/sync`
Operator or admin. Checks the firewall now (for example right after `ufw reload`) and returns the same object.

## Telegram alerts

Admin only. When a stream destination or DNS upstream goes down or comes back, or a forward cannot start, a message is sent to a Telegram chat. Alerts within 5 seconds of each other are sent as one message.

### `GET /settings/telegram`
```json
{ "enabled": true, "chat_id": "-1001234567890", "token_set": true, "token_hint": "123456789:…" }
```
The bot token is never returned.

### `POST /settings/telegram`
```json
{ "enabled": true, "bot_token": "123456789:AAF...", "chat_id": "-1001234567890" }
```
- `bot_token`: from @BotFather. Left out or empty, the saved token is kept.
- `chat_id`: a user or group ID (number, negative for groups) or `@channelname`. Empty removes it.
- `enabled` needs both a token and a chat ID.

Returns the settings as in `GET`.

### `POST /settings/telegram/test`
Sends a test message with the settings in the body (same as `POST /settings/telegram`, nothing is saved; an empty token uses the saved one). Fails with `400` and Telegram's reason, for example `Telegram refused the message: Unauthorized`.

---

## Access Control

### `GET /access-lists`
List all Access Control Lists.

### `POST /access-lists`
Create a new ACL.

---

## Tools

Operators and admins only. Each run counts against a per-user limit; over it the answer is `429 Too Many Requests` with a `Retry-After` header (seconds). A failure that is the answer, such as a name that does not resolve, comes back as `200` with `{ "error": "..." }`.

### `POST /tools/dns`
```json
{
  "name": "example.com",
  "types": ["A", "AAAA"],
  "servers": [
    { "type": "system" },
    { "type": "udp", "host": "1.1.1.1", "port": 53 },
    { "type": "dot", "host": "1.1.1.1", "tls_name": "cloudflare-dns.com" },
    { "type": "doh", "host": "https://dns.google/dns-query" }
  ],
  "recursion": true,
  "dnssec": false,
  "timeout_ms": 5000
}
```
Up to 4 types and 6 servers, at most 12 queries (servers × types) at once, sent together. An IP address as `name` is looked up as PTR. Returns `{ name, reverse, results: [{ server_index, server, type, elapsed_ms, answer, error }] }`; `answer` has `rcode`, `flags`, `answer`, `authority`, `additional` (records of `name`, `type`, `class`, `ttl`, `data`) and `edns`. Limit: 20 queries a second and 300 a minute per user.

### `POST /tools/port`
`{ "host": "db.internal", "port": 5432, "timeout_ms": 5000 }` — returns `{ host, port, resolve_ms, open, attempts: [{ address, result, elapsed_ms, error }] }`, `result` being `open`, `refused`, `timeout`, `unreachable` or `error`.

### `POST /tools/http`
```json
{
  "url": "https://app.example.com/health",
  "method": "GET",
  "headers": [{ "name": "Authorization", "value": "Bearer ..." }],
  "body": null,
  "connect_to": "127.0.0.1",
  "follow_redirects": true,
  "verify_tls": true,
  "timeout_ms": 10000
}
```
`connect_to` is an address or host name (used for every port of the URL's host) or `address:port` (for the URL's port only). Up to 30 headers (not `Content-Length`, `Transfer-Encoding` or connection headers), a body up to 64 KB, a timeout up to 30 s, up to 10 redirects. Returns `{ hops: [...], too_many_redirects }`; each hop has `url`, `method`, `address`, `status`, `reason`, `version`, `headers`, `tls`, `timing`, `body` (text, up to 64 KB), `body_bytes`, `redirect_to`, `error` and `error_kind`.

### `POST /tools/tls`
`{ "host": "example.com", "port": 443, "sni": null, "timeout_ms": 5000 }` — returns the address, `protocol`, `cipher`, `alpn`, `trusted`, `verify_error`, `name_matches` and the certificate `chain`.

### `POST /tools/preflight`
`{ "domain": "app.example.com" }` (or `*.example.com`) — returns `{ domain, wildcard, ready, checks: [{ id, status, detail }] }` with checks `name`, `dns`, `server_ip`, `points_here`, `caa`, `http01`, `certificate` and `host`, each `pass`, `warn`, `fail`, `info` or `skip`.

### `POST /tools/route`
`{ "url": "https://app.example.com/api/x", "client_ip": "203.0.113.7" }` — what the proxy would do with the request, from the current configuration; no request is sent. `outcome.kind` is `blocked`, `acme`, `not_found`, `force_https`, `redirect`, `forbidden`, `auth`, `no_targets` or `proxy`, with the host, access list, location, upstream and certificate details that led there. Limit: 120 a minute per user.

## Monitoring

### `GET /stats/realtime`
Get current traffic statistics.

### `GET /stats/history`
Get historical traffic data (time-series).

### `GET /audit-logs`
Get recent admin activity logs.

### `GET /system`
Admin only. A read-only snapshot of the server, refreshed every 3 seconds: operating system, CPU (total and per core, load average), memory (with the container limit when there is one), disks, network interfaces with current rates, the proxy-manager process, the ports in use, the settings that come from environment variables (secrets are never returned, the ACME email is masked), the size of the data folder and the number of hosts, forwards, access lists, users and certificates.

### `GET /metrics` (Root Level)
Prometheus compatible metrics.

---

*Note: For a full list of endpoints and parameters, refer to the `src/api/mod.rs` file.*
