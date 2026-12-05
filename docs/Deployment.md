# Deployment Guide

Best practices for deploying proxy-manager in a production environment.

## Table of Contents
- [Docker Deployment](#docker-deployment)
- [Persistence](#persistence)
- [Security](#security)
- [Performance Tuning](#performance-tuning)

## Docker Deployment
Using Docker is the recommended way to deploy.

### Sample `docker-compose.yml`
```yaml
services:
  proxy-manager:
    image: ghcr.io/rtlbd/proxy-manager:latest
    container_name: proxy-manager
    restart: always
    network_mode: host # Recommended for port/DNS forwards and performance
    cap_add:
      - NET_ADMIN      # lets proxy-manager allow forward ports in the host firewall
    env_file: .env     # see .env.example; set JWT_SECRET and the admin login
    volumes:
      - ./data:/app/data
      - ./letsencrypt:/etc/letsencrypt
      - ./logs:/app/logs
```

In `.env`, consider `RUST_LOG=warn` to reduce log noise in production.

### Port and DNS forwards
With `network_mode: host`, ports added under **Forward → Port** and **Forward → DNS** are reachable right away. If you publish ports instead, add each forward port to `ports:` and recreate the container, for example:

```yaml
    ports:
      - "80:8080"
      - "443:443"
      - "2030:2030"
      - "53:53/udp"   # DNS forward
      - "53:53/tcp"
      - "853:853/tcp" # DNS over TLS (SNI port forward)
```

Ports below 1024 need the `NET_BIND_SERVICE` capability, which the root user in the image has. On the host, stop `systemd-resolved`'s stub listener before using port 53.

### Host firewall
proxy-manager allows the listening port of every running port and DNS forward in the server's firewall, and removes the rule when the forward is deleted, stopped or moved to another port. This needs `network_mode: host` and `cap_add: [NET_ADMIN]` (or running the binary as root without Docker). With published ports (`ports:`), Docker's own rules decide what is reachable and this does not apply.

- **ufw**: rules go at the end of `ufw-user-input`, after your own `ufw allow` / `ufw deny` rules, so a `ufw deny` for the same port still wins.
- **iptables** (nf_tables or legacy) and **nftables**: rules go just before the first rule that drops or rejects everything (also when it sits in a chain that `INPUT` jumps to), or at the end of the chain when its policy is drop. A chain that lets everything in gets no rule.
- Only rules with the comment `proxy-manager` are added or removed; your own rules are never changed.
- The rules live in the kernel only. After a reboot, `ufw reload` or a firewall restart they are added again within 30 seconds (or click **Check again** under **Forward → Port / DNS**). `ufw status` does not list them; see them with `sudo iptables -S ufw-user-input` or `sudo nft list ruleset | grep proxy-manager`.
- A cloud firewall (AWS security group, Hetzner/DigitalOcean firewall, ...) is outside the server: open the port there yourself.
- Set `PROXY_MANAGER_FIREWALL=off` to turn this off; the rules added earlier are removed at the next start.

## Persistence
It is crucial to mount the `/app/data` volume. This directory contains:
- `data.db`: The SQLite database with all your configurations.
- `certs/`: All generated SSL certificates and private keys.

Without this volume, all your settings and certificates will be lost when the container is deleted.

For Let's Encrypt, you should also persist `/etc/letsencrypt`. Certbot stores ACME account metadata, renewal configuration, archive material, and the `live/` symlinks there. Without it, container restarts can break renewals even if `/app/data` is preserved.

## Security
1. **JWT Secret**: Always set `JWT_SECRET` in `.env` to a unique, random string (e.g. `openssl rand -hex 32`). If it is not set, proxy-manager logs a warning and uses a built-in default that anyone could use to forge logins.
2. **Admin Login**: Set `PROXY_MANAGER_ADMIN_USERNAME` and `PROXY_MANAGER_ADMIN_PASSWORD` before the first start, or change the default `admin` / `changeme` password right after logging in. Keep `.env` out of version control.
3. **Dashboard Port**: By default, the dashboard is on port 2030. Consider restricting access to this port via a firewall or a VPN.
4. **Running as Non-Root**: The Docker image is designed to run with necessary capabilities to bind to ports 80/443 without being full root where possible, but `network_mode: host` usually requires higher privileges.
5. **Trusted Proxy Headers**: If proxy-manager is behind another reverse proxy/load balancer, set `PROXY_MANAGER_TRUSTED_PROXY_IPS` (or `TRUSTED_PROXY_IPS`) to the IP addresses of the immediate upstream proxy hop. By default, only loopback (`127.0.0.1`, `::1`) is trusted for forwarded headers.
6. **HTTP-01 Validation**: Let's Encrypt must be able to reach proxy-manager on external port 80. proxy-manager intercepts `/.well-known/acme-challenge/*` before normal host routing and HTTPS redirect handling.

### Trusted Proxy Example

```env
# .env
PROXY_MANAGER_TRUSTED_PROXY_IPS=127.0.0.1,10.0.0.10
```

Without this setting in proxied deployments, `X-Forwarded-For` and `X-Forwarded-Proto` may be ignored, which can change ACL and SSL-force behavior.

## Performance Tuning
Pingora is highly efficient, but you can optimize it further:
- **File Descriptors**: Ensure your host system has a high enough limit for open files (`ulimit -n`).
- **CPU Pinning**: For extreme performance, consider pinning the process to specific CPU cores.
- **Log Rotation**: Logs can grow quickly. Ensure you have a log rotation mechanism in place (the app logs to `logs/access.log`).

## Troubleshooting
If you encounter issues binding to port 443:
- Check if another service (like Nginx or Apache) is already using it.
- Ensure the user running the container has the `CAP_NET_BIND_SERVICE` capability.
