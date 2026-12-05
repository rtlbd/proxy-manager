# Features

proxy-manager is packed with features designed for performance and ease of use.

## Table of Contents
- [Proxy Hosts](#proxy-hosts)
- [SSL/TLS Management](#ssltls-management)
- [Forward](#forward)
- [Access Control Lists](#access-control-lists)
- [Monitoring & Stats](#monitoring--stats)
- [Tools](#tools)
- [System](#system)

## Proxy Hosts
Manage your HTTP/HTTPS reverse proxy rules with ease.
- **Domain Management**: Map multiple domains to different backends.
- **Path Routing**: Route requests based on URL paths (e.g., `/api` to one backend, `/` to another).
- **Load Balancing**: Distribute traffic across multiple upstream servers using the **Random** strategy.
- **Path Rewriting**: Strip or modify paths before forwarding to the upstream.
- **Custom Headers**: Add, modify, or remove HTTP headers for both requests and responses.

## SSL/TLS Management
Automated certificate management powered by Let's Encrypt and Certbot.
- **HTTP-01 Challenge**: Simple validation for standard domains.
- **DNS-01 Challenge**: Support for **Wildcard Certificates** (`*.example.com`).
- **DNS Providers**: Integrated support for Cloudflare, AWS Route53, DigitalOcean, and more.
- **Automatic Renewal**: Certificates are automatically renewed before they expire.
- **Custom Certificates**: Upload your own existing SSL certificates.

## Forward
The **Forward** menu sends sites, ports and DNS somewhere else. It has three pages.

### Redirect
- Send every visitor of a domain to another URL with `301`, `302`, `303`, `307` or `308`.
- **Keep path**: `old.example.com/a?b=1` goes to `new.example.com/a?b=1`, or turn it off to send everyone to exactly one page.
- Issue a Let's Encrypt certificate for the old domain from the same page, so `https://` links to it keep working.

### Port
Forward raw TCP and UDP traffic.
- **TCP and UDP**: databases (MySQL, Postgres), SSH, game servers, and anything else that is not HTTP. TCP and UDP can share a port number.
- **SNI routing**: on one TCP port, send TLS connections to different servers by the server name the client asks for (`*.bka.sh` to one address, `dns.example.com` to another), without decrypting anything. Connections that match no route go to the default destination, or are closed when there is none.
- **Several destinations** (TCP): give the default and each SNI route up to 16 destinations, shared **fastest**, **round robin** or by **failover**. When one does not accept a connection, the next one is tried at once.
- **Health and traffic**: every destination shows up or down with its connect time and last error, checked by real connections and, if you want, by a TCP health check every 10 s to 5 min. Each stream shows its open and total connections, failures and bytes in each direction. A UDP stream shows when its destination last replied.
- **Safe changes**: the port is opened before the change is saved; if it is busy you get the reason and the old forward keeps running. Each forward shows whether it is running.
- **Access lists**: limit a forward to some IP addresses.

<img width="1300" alt="Port forwarding" src="images/forward.png" />

### DNS
Answer DNS queries on this server by asking another resolver.
- Listen on UDP, TCP or both (for example on port 53).
- Upstream over plain **UDP**, **TCP**, **DNS over TLS (DoT)** or **DNS over HTTPS (DoH)**, with presets for Cloudflare, Google and Quad9.
- **Up to 8 upstreams**, mixed freely, shared **fastest** (default), **round robin** or by **failover**. A failed query is asked again of the next upstream at once.
- **Health checks with a real query**: every upstream is asked for a name (default `example.com`) every 10 seconds; each one shows up or down, its answer time and its last error.
- Certificates are verified; connections to the upstream are reused.
- Clients get `SERVFAIL` when no upstream answers, and big answers are truncated so clients retry over TCP.

### Host firewall
When proxy-manager runs with host networking and `NET_ADMIN` (or as root), the listening port of every running port and DNS forward is allowed in the server's firewall, and closed again when the forward is deleted, stopped or moved.
- Works with **ufw**, **iptables** (nf_tables and legacy) and **nftables**. With ufw, a `ufw deny` for the same port still wins.
- Only rules marked `proxy-manager` are touched; your own rules are never changed.
- Rules are checked every 30 seconds and added again after a reboot or `ufw reload`.
- A box above each forward list shows the firewall, the ports allowed now and any problem, with **Check again**; each running forward shows **Open in firewall**.
- `PROXY_MANAGER_FIREWALL=off` turns it off. A cloud firewall (security group) is not changed.

### Telegram alerts
Admins can connect a Telegram bot in **Settings**. When a destination or upstream goes down or comes back, or a forward cannot start, a message arrives in the chat (alerts close together come as one message).

<img width="1300" alt="DNS forwarding" src="images/dns-forward.png" />

## Access Control Lists (ACL)
Secure your hosts with IP-based or User-based restrictions.
- **IP Whitelisting/Blacklisting**: Allow or deny traffic based on source IP address.
- **Basic Auth**: Protect your web services with a username and password.
- **Global or Host-specific**: Apply ACLs to specific proxy hosts.

## Monitoring & Stats
Keep an eye on your traffic in real-time.
- **Real-time Dashboard**: View current requests per second, bandwidth, and status codes.
- **Historical Data**: Analyze traffic patterns over time with built-in charts.
- **Audit Logs**: Track configuration changes made by administrators.
- **Access Logs**: View detailed proxy logs for troubleshooting.
- **Prometheus Metrics**: Export metrics to your existing monitoring stack (Grafana/Prometheus) via the `/metrics` endpoint.

## Tools
Diagnostics run from the proxy-manager server, for operators and admins. Every run is limited per user (DNS: 20 queries a second and 300 a minute; the other network tools: 30 runs a minute) and written to the audit log, once a minute for a repeated run.
- **SSL Pre-flight**: before asking Let's Encrypt for a certificate, checks the domain name, its A/AAAA records (asked of public resolvers), this server's public address and whether the domain points to it (an AAAA record elsewhere is flagged, as Let's Encrypt tries IPv6 first), the CAA records, and the HTTP-01 challenge: a test file is served through the proxy and fetched from the domain's address on port 80. A wildcard needs a DNS provider instead. The HTTP-01 check is made from the server itself, so a router without NAT loopback can fail it while Let's Encrypt would succeed.
- **DNS Lookup**: any name, any server: the system resolver, UDP, TCP, DNS over TLS or DNS over HTTPS, on any port. A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, PTR, DS, DNSKEY and HTTPS records (up to four at once); an IP address becomes a PTR lookup. Recursion and the DNSSEC DO bit can be set. Repeat the query up to 50 times (at least 200 ms apart) for min/avg/p95/max times, how often each answer came and the TTLs, or add up to six servers to compare them side by side.
- **Port Check**: opens a TCP connection to a host and port from the server, trying every address the name resolves to.
- **HTTP Tester**: sends a request (GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS, with headers and a body) and shows each redirect with its status, headers, body (up to 64 KB), certificate and timing (DNS, connect, TLS, wait, download). *Connect to* sends it to another address than DNS gives, like `curl --resolve` (an address alone) or `curl --connect-to` (address and port).
- **SSL Inspector**: connects to a TLS server, with an optional SNI name, and shows the protocol, cipher, ALPN, whether the certificate is trusted and valid for the name, and every certificate of the chain (names, validity, key, issuer, fingerprint).
- **Route Tester**: type a URL, optionally with a client IP, and see what the proxy does with it, step by step, from the live configuration: the block list, the certificate challenge, the host, Force HTTPS, the redirect, the access list (which IP rule decided, and whether a password is asked), the location and rewritten path, the upstream addresses, timeouts and added headers, and the certificate served. It uses the same routing code as the proxy, and sends no request.

<img width="1300" alt="DNS lookup" src="images/tools-dns.png" />

<img width="1300" alt="Route tester" src="images/tools-route.png" />

## System
A read-only page for admins that shows the server proxy-manager runs on, updated every 3 seconds:
- Operating system, kernel, host name, architecture, uptime and whether it runs in a container.
- CPU use (total and per core, with load average) and memory, inside the container's limit when there is one, with a chart of the last few minutes.
- Disks, network interfaces with current traffic, and the proxy-manager process (memory, threads, open files).
- The ports in use and the settings that come from environment variables (secrets are never shown), the size of the data folder and how many hosts, forwards and users there are.

<img width="1300" alt="System" src="images/system.png" />
