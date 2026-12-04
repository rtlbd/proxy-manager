<div align="center">

<img width="180" height="180" src="https://github.com/user-attachments/assets/3c9ec9cd-02f6-4a96-85e8-c125adb628cb" alt="proxy-manager logo" />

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

<img width="1302" height="724" alt="image" src="https://github.com/user-attachments/assets/aeb84f5a-5db8-4f8a-94cc-d355301907f4" />
<img width="1301" height="707" alt="image" src="https://github.com/user-attachments/assets/62add77b-a909-4ffb-8102-3b57c2007c3b" />
<img width="1289" height="637" alt="image" src="https://github.com/user-attachments/assets/9d0e3a07-f79a-4f45-9fe3-d97ae9867fef" />
<img width="1301" height="538" alt="image" src="https://github.com/user-attachments/assets/a1dfd699-492f-4218-8a23-579e9fdb17aa" />

## ✨ Features

| Feature | Description |
| :--- | :--- |
| **⚡️ High Performance** | Powered by **Rust** & **Pingora** for ultra-low latency and high throughput. |
| **🔄 Zero-Downtime** | Dynamic architecture allows configuration changes without restarting the process. |
| **🔒 SSL Automation** | **HTTP-01** and **DNS-01 (Wildcard)** support via Let's Encrypt. |
| **🌐 Proxy Hosts** | Easy management of virtual hosts, path routing, and advanced rewriting. |
| **📡 L4 Streams** | **TCP/UDP** forwarding for databases, game servers, and other non-HTTP services. |
| **🛡️ Access Control** | Secure your services with IP Whitelists/Blacklists and Basic Authentication. |
| **📊 Real-time Stats** | Live traffic monitoring, status codes, and historical data visualization. |
| **🐳 Docker Ready** | Single-container deployment with a lightweight footprint. |

## 🚀 Quick Start

The fastest way to get started is using **Docker Compose**.

### 1. Create `docker-compose.yml`

```yaml
services:
  proxy-manager:
    image: ghcr.io/rtlbd/proxy-manager:latest
    container_name: proxy-manager
    restart: always
    network_mode: host # Recommended for performance & L4 streams
    volumes:
      - ./data:/app/data        # Database & Certs
      - ./letsencrypt:/etc/letsencrypt # Certbot account, renewal, and live cert state
      - ./logs:/app/logs        # Access Logs
    environment:
      - JWT_SECRET=changeme_in_production_please
      - RUST_LOG=info
```

> **Note**: We recommend `network_mode: host` for best performance and simplified port management. If you prefer bridge mode, ensure you map ports `80:8080`, `443:443`, and `2030:2030`.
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

If your traffic path is `Client -> Cloudflare/Nginx/ALB -> proxy-manager`, set `PPM_TRUSTED_PROXY_IPS` (or `TRUSTED_PROXY_IPS`) to the IP(s) of the immediate proxy hop. Otherwise, proxy-manager only trusts loopback for forwarded headers and may not use `X-Forwarded-For` / `X-Forwarded-Proto`.

Example:

```bash
PPM_TRUSTED_PROXY_IPS=127.0.0.1,10.0.0.10
```

### 2. Start the Service

```bash
docker compose up -d
```

### 3. Access Dashboard

Visit **http://localhost:2030** (or your server IP) and log in:

*   **Username:** `admin`
*   **Password:** `changeme`

> ⚠️ **Important:** Please change your password immediately after logging in.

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
| `src/` | Rust server (API, proxy, TLS, streams) |
| `web/` | React + Vite dashboard |
| `docs/` | Documentation |

### Native Development
You can run the Rust server and the web UI independently for faster iteration. Requires Rust 1.100+ and Node.js 22+.

1.  **Server**: `cargo run` from the repository root (listens on 2030, 8080 and 443)
2.  **Web UI**: `cd web && npm install && npm run dev` (proxies `/api` to port 2030)

See the **[Development Setup](docs/Development-Setup.md)** guide for details.

## ❤️ Support the Project

**Is proxy-manager saving you time?**

This project is built with love, caffeine, and many sleepless nights. If you'd like to support the development, server costs, and new features, consider buying me a coffee! ☕️

<div align="center">
  <a href="https://www.buymeacoffee.com/dduldduck" target="_blank">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" width="180" />
  </a>
</div>

## 🤝 Contributing

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

Please check our **[Contributing Guide](docs/Contributing-Guide.md)** for guidelines.

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.
