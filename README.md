<div align="center">

<img width="180" height="180" src="docs/images/logo.svg" alt="proxy-manager logo" />

# proxy-manager

**High-Performance • Zero-Downtime • Modern UI**

Built on Cloudflare's [Pingora](https://github.com/cloudflare/pingora) and Rust.

[![Documentation](https://img.shields.io/badge/Documentation-docs-book?style=for-the-badge&logo=gitbook&logoColor=white)](docs/README.md)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![Container](https://img.shields.io/badge/Container-ghcr.io-blue.svg?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/rtlbd/proxy-manager/pkgs/container/proxy-manager)

[![Rust](https://img.shields.io/badge/Backend-Rust-black?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![React](https://img.shields.io/badge/Frontend-React_19-black?style=flat-square&logo=react)](https://react.dev/)
[![Tailwind](https://img.shields.io/badge/Style-Tailwind_CSS-black?style=flat-square&logo=tailwindcss)](https://tailwindcss.com/)

[Features](#-features) • [Quick Start](#-quick-start) • [Documentation](#-documentation) • [Contributing](#-contributing)

</div>

---

## 📖 Overview

**proxy-manager** is a next-generation reverse proxy solution designed for speed and reliability. It combines the raw performance of Rust and Cloudflare's Pingora framework with a beautiful, modern React dashboard.

Unlike traditional proxies, proxy-manager supports **zero-downtime configuration reloading**, meaning your active connections are never dropped when you add hosts or change SSL settings.

<img width="1300" alt="proxy-manager dashboard" src="docs/images/dashboard.png" />
<img width="1300" alt="Proxy hosts" src="docs/images/hosts.png" />
<img width="1300" alt="Port forwarding" src="docs/images/forward.png" />
<img width="1300" alt="System" src="docs/images/system.png" />
<img width="1300" alt="Access lists" src="docs/images/access-lists.png" />

## ✨ Features

| Feature | Description |
| :--- | :--- |
| **⚡️ High Performance** | Powered by **Rust** & **Pingora** for ultra-low latency and high throughput. |
| **🔄 Zero-Downtime** | Dynamic architecture allows configuration changes without restarting the process. |
| **🔒 SSL Automation** | **HTTP-01** and **DNS-01 (Wildcard)** support via Let's Encrypt. |
| **🌐 Proxy Hosts** | Easy management of virtual hosts, path routing, and advanced rewriting. |
| **↪️ Forward** | Domain **redirects**, **TCP/UDP** port forwarding with **SNI** routing, and **DNS** forwarding to DNS over TLS/HTTPS. Forward ports are opened in the host firewall (ufw, iptables, nftables) automatically. |
| **🧰 Tools** | SSL pre-flight for Let's Encrypt, DNS lookup against any server (UDP/TCP/DoT/DoH, repeat and compare), port check, HTTP tester, SSL inspector and a route tester. |
| **🖥️ System** | OS, CPU, memory, disk and network usage of the server at a glance. |
| **🛡️ Access Control** | Secure your services with IP Whitelists/Blacklists and Basic Authentication. |
| **📊 Real-time Stats** | Live traffic monitoring, status codes, and historical data visualization. |
| **📱 Mobile Friendly** | Responsive dashboard that works on phones, tablets and desktops. |
| **🐳 Docker Ready** | Single-container deployment with a lightweight footprint. |

## 🚀 Quick Start

The fastest way to get started is using **Docker Compose**.

### 1. Create `.env`

```bash
curl -o .env https://raw.githubusercontent.com/rtlbd/proxy-manager/main/.env.example
```

Open `.env` and set at least:

- `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD`: your dashboard login (used to create the first admin account)
- `JWT_SECRET`: a long random string, e.g. from `openssl rand -hex 32`
- `ACME_CONTACT_EMAIL`: your email for Let's Encrypt

Every available setting is described in [`.env.example`](.env.example).

### 2. Create `docker-compose.yml`

```yaml
services:
  proxy-manager:
    image: ghcr.io/rtlbd/proxy-manager:latest
    container_name: proxy-manager
    restart: always
    network_mode: host # Recommended for performance & port/DNS forwards
    cap_add:
      - NET_ADMIN      # Allow forward ports in the host firewall (ufw/iptables/nftables)
    env_file: .env     # Admin login, JWT_SECRET and other settings
    volumes:
      - ./data:/app/data        # Database & Certs
      - ./letsencrypt:/etc/letsencrypt # Certbot account, renewal, and live cert state
      - ./logs:/app/logs        # Access Logs
```

> **Note**: We recommend `network_mode: host` for best performance and simplified port management. If you prefer bridge mode, map ports `80:8080`, `443:443` and `2030:2030`, plus every forward port: the repository's [`docker-compose.yml`](docker-compose.yml) does this, including `53` (TCP and UDP) for a DNS forward and `853` for DNS over TLS.
>
> For Let's Encrypt, keep both `./data:/app/data` and `./letsencrypt:/etc/letsencrypt` mounted. HTTP-01 validation reaches proxy-manager over host port 80, which the container forwards to the app's internal port 8080.

### Advanced upstream controls

Proxy Hosts and Locations now support optional advanced upstream overrides in the UI:

- `connection_timeout_ms`
- `read_timeout_ms`
- `write_timeout_ms`
- `max_request_body_bytes`

If left blank, proxy-manager keeps its current built-in defaults:

- connection timeout: `500ms`
- read timeout: `10000ms`
- write timeout: `5000ms`

Location-level values override host-level values. Upgrade/WebSocket requests continue to disable upstream read/write timeouts to avoid idle disconnects.

### Optional: If you run proxy-manager behind another reverse proxy

If your traffic path is `Client -> Cloudflare/Nginx/ALB -> proxy-manager`, set `PROXY_MANAGER_TRUSTED_PROXY_IPS` (or `TRUSTED_PROXY_IPS`) to the IP(s) of the immediate proxy hop. Otherwise, proxy-manager only trusts loopback for forwarded headers and may not use `X-Forwarded-For` / `X-Forwarded-Proto`.

Example:

```bash
PROXY_MANAGER_TRUSTED_PROXY_IPS=127.0.0.1,10.0.0.10
```

### 3. Start the Service

```bash
docker compose up -d
```

### 4. Access Dashboard

Visit **http://localhost:2030** (or your server IP) and log in with the `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD` from your `.env`.

> ⚠️ **Important:** If you did not set them, the default login is `admin` / `changeme`. Change the password immediately after logging in. The `.env` values only create the first admin account; later password changes are made in the dashboard.

## 📚 Documentation

Full documentation lives in the [`docs/`](docs/README.md) folder:

*   **[Getting Started](docs/Getting-Started.md)** - Installation and first steps.
*   **[Configuration Guide](docs/Configuration-Guide.md)** - Deep dive into Proxy Hosts, SSL, and ACLs.
*   **[Architecture](docs/Architecture.md)** - Understand the Control Plane and Data Plane.
*   **[API Reference](docs/API-Documentation.md)** - Integrate with our REST API.
*   **[FAQ & Troubleshooting](docs/FAQ.md)** - Common solutions.

## 🛠️ Development

Want to contribute or build from source?

### Repository layout

| Path | Contents |
| :--- | :--- |
| `src/` | Rust server (API, proxy, TLS, forwards) |
| `web/` | React + Vite dashboard |
| `docs/` | Documentation |

### Native Development
You can run the Rust server and the web UI independently for faster iteration. Requires Rust 1.100+ and Node.js 22+.

1.  **Server**: `cargo run` from the repository root (listens on 2030, 8080 and 443)
2.  **Web UI**: `cd web && npm install && npm run dev` (proxies `/api` to port 2030)

See the **[Development Setup](docs/Development-Setup.md)** guide for details.

## 🤝 Contributing

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

Please check our **[Contributing Guide](docs/Contributing-Guide.md)** for guidelines.

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.
