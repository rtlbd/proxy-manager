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

Forward a TCP or UDP port to another address. A TCP port can also be routed by the TLS server name (SNI) the client sends, without decrypting anything. TCP and UDP on the same port number are separate streams.

Listing is open to every logged-in user; adding and deleting needs the `operator` or `admin` role.

### `GET /streams`
List all streams with their live status.

```json
[
  {
    "id": 1,
    "listen_port": 853,
    "protocol": "tcp",
    "forward_host": null,
    "forward_port": null,
    "access_list_id": null,
    "sni_routes": [
      { "pattern": "*.bka.sh", "forward_host": "10.0.0.21", "forward_port": 853 }
    ],
    "status": "running",
    "error": null
  }
]
```

`status` is `running`, `error` (with the reason in `error`) or `stopped`.

### `POST /streams`
Add a stream, or replace the stream on the same port and protocol.

**Request Body:**
```json
{
  "listen_port": 853,
  "protocol": "tcp",
  "forward_host": "10.0.0.20",
  "forward_port": 853,
  "access_list_id": null,
  "sni_routes": [
    { "pattern": "*.bka.sh", "forward_host": "10.0.0.21", "forward_port": 853 },
    { "pattern": "dns.example.com", "forward_host": "10.0.0.22", "forward_port": 853 }
  ]
}
```

- `protocol`: `tcp` (default) or `udp`.
- `forward_host` / `forward_port`: the default destination. Optional when `sni_routes` is given: connections that match no route are then closed.
- `sni_routes` (TCP only): `pattern` is an exact name (`dns.example.com`) or a wildcard (`*.example.com`, which matches any subdomain at any depth but not `example.com` itself). Exact names win over wildcards, and a longer wildcard wins over a shorter one. Names are compared without regard to case.
- `access_list_id`: only the IP rules of the access list apply (first matching rule wins; any `allow` rule refuses addresses that are not listed). The global `PROXY_MANAGER_BLOCKED_IPS` also applies.

The port is opened before anything is saved. If it cannot be opened (for example because another program uses it), the request fails with `400` and the reason, and the old stream on that port keeps running. Ports 2030/tcp, 8080/tcp and 443/tcp are refused because proxy-manager uses them, and so is a port that a DNS forward already uses.

TCP connections are closed after 10 minutes without traffic; UDP sessions after 60 seconds.

### `DELETE /streams/{port}`
Delete the TCP and UDP streams on a port.

### `DELETE /streams/{port}/{protocol}`
Delete only the `tcp` or `udp` stream on a port.

---

## DNS forwarding

Answer DNS queries on a port of this server by asking another resolver. Clients send ordinary DNS (UDP or TCP); the upstream can be plain DNS over UDP or TCP, DNS over TLS (DoT) or DNS over HTTPS (DoH).

### `GET /dns-forwards`
List all DNS forwards with the status of each listener.

```json
[
  {
    "id": 1,
    "listen_port": 53,
    "listen_protocol": "both",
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

### `POST /dns-forwards`
Add a DNS forward, or replace the one on the same port.

**Request Body:**
```json
{
  "listen_port": 53,
  "listen_protocol": "both",
  "upstream_type": "dot",
  "upstream": "1.1.1.1",
  "upstream_port": 853,
  "tls_name": "cloudflare-dns.com",
  "access_list_id": null
}
```

- `listen_protocol`: `udp`, `tcp` or `both` (default). `both` is best: clients retry over TCP when an answer is too big for UDP.
- `upstream_type`: `udp`, `tcp`, `dot` or `doh`.
- `upstream`: a host name or IP address; for `doh`, the full `https://` URL (for example `https://dns.google/dns-query`).
- `upstream_port`: optional; defaults to 53, or 853 for DoT. Not used for DoH (put the port in the URL).
- `tls_name` (DoT only): the name on the server's certificate. Defaults to `upstream`. Needed when `upstream` is an IP address, for example `1.1.1.1` with `cloudflare-dns.com`.
- `access_list_id`: as for streams.

Certificates are always verified for DoT and DoH. When the upstream fails or times out (5 seconds), the client gets a `SERVFAIL` answer. Answers that are too big for the client's UDP limit (512 bytes, or the EDNS size it announces) are sent truncated, so the client retries over TCP.

### `DELETE /dns-forwards/{port}`
Delete the DNS forward on a port.

---

## Access Control

### `GET /access-lists`
List all Access Control Lists.

### `POST /access-lists`
Create a new ACL.

---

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
