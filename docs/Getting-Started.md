# Getting Started

Welcome to proxy-manager! This guide will help you get your proxy up and running in minutes.

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Installation](#installation)
3. [First Login](#first-login)
4. [Creating Your First Proxy Host](#creating-your-first-proxy-host)

## Prerequisites
- [Docker](https://docs.docker.com/get-docker/) and [Docker Compose](https://docs.docker.com/compose/install/) installed.
- Ports 80 and 443 available for the proxy.
- Port 2030 available for the management dashboard.

## Installation

### Using Docker Compose (Recommended)
First create a `.env` file with your settings:

```bash
curl -o .env https://raw.githubusercontent.com/rtlbd/proxy-manager/main/.env.example
```

Open `.env` and set at least:

- `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD`: your dashboard login (used to create the first admin account)
- `JWT_SECRET`: a long random string, e.g. from `openssl rand -hex 32`
- `ACME_CONTACT_EMAIL`: your email for Let's Encrypt

Every available setting is described in [`.env.example`](../.env.example).

Then create a `docker-compose.yml` file:

```yaml
services:
  proxy-manager:
    image: ghcr.io/rtlbd/proxy-manager:latest
    container_name: proxy-manager
    restart: always
    env_file: .env
    ports:
      - "80:8080"   # HTTP Proxy
      - "443:443"   # HTTPS Proxy
      - "2030:2030" # Dashboard/API
      - "53:53/tcp" # DNS forward (Forward -> DNS)
      - "53:53/udp"
      - "853:853/tcp" # DNS over TLS port forward (Forward -> Port)
    volumes:
      - ./data:/app/data
      - ./letsencrypt:/etc/letsencrypt
      - ./logs:/app/logs
```

Port 53 must be free on the host: on Ubuntu and many other distributions, `systemd-resolved` listens on it. Set `DNSStubListener=no` in `/etc/systemd/resolved.conf` and run `systemctl restart systemd-resolved`, or leave out the `53` lines if you do not forward DNS.

Run the container:
```bash
docker compose up -d
```

If you plan to use Let's Encrypt, keep both volumes mounted. `/app/data` stores app state and copied certificates, while `/etc/letsencrypt` stores Certbot account data, renewal metadata, and the live certificate tree used during issuance and renewal.

## First Login
1. Open your browser and navigate to `http://your-server-ip:2030`.
2. Log in with `PROXY_MANAGER_ADMIN_USERNAME` / `PROXY_MANAGER_ADMIN_PASSWORD` from your `.env`. If you left them empty, the default is `admin` / `changeme`.
3. **Important**: If you used the default password, change it immediately in the user settings. The `.env` values only create the first admin account; changing them later does not change an existing password.

## Creating Your First Proxy Host
1. Go to the **Proxy Hosts** tab.
2. Click **Add Proxy Host**.
3. Enter your domain (e.g., `app.example.com`).
4. Enter the **Forward Host** (e.g., `192.168.1.10`) and **Forward Port** (e.g., `3000`).
5. Click **Save**.
6. Your application should now be accessible via `http://app.example.com`.

---
Next: [Configuration Guide](Configuration-Guide.md)
