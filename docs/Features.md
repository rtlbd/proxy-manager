# Features

proxy-manager is packed with features designed for performance and ease of use.

## Table of Contents
- [Proxy Hosts](#proxy-hosts)
- [SSL/TLS Management](#ssltls-management)
- [Forward](#forward)
- [Access Control Lists](#access-control-lists)
- [Monitoring & Stats](#monitoring--stats)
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

## System
A read-only page for admins that shows the server proxy-manager runs on, updated every 3 seconds:
- Operating system, kernel, host name, architecture, uptime and whether it runs in a container.
- CPU use (total and per core, with load average) and memory, inside the container's limit when there is one, with a chart of the last few minutes.
- Disks, network interfaces with current traffic, and the proxy-manager process (memory, threads, open files).
- The ports in use and the settings that come from environment variables (secrets are never shown), the size of the data folder and how many hosts, forwards and users there are.

<img width="1300" alt="System" src="images/system.png" />
