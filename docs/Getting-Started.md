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
Create a `docker-compose.yml` file:

```yaml
services:
  proxy-manager:
    image: ghcr.io/rtlbd/proxy-manager:latest
    container_name: proxy-manager
    restart: always
    ports:
      - "80:8080"   # HTTP Proxy
      - "443:443"   # HTTPS Proxy
      - "2030:2030" # Dashboard/API
    volumes:
      - ./data:/app/data
      - ./letsencrypt:/etc/letsencrypt
      - ./logs:/app/logs
    environment:
      - JWT_SECRET=your_super_secret_key
      - RUST_LOG=info
```

Run the container:
```bash
docker compose up -d
```

If you plan to use Let's Encrypt, keep both volumes mounted. `/app/data` stores app state and copied certificates, while `/etc/letsencrypt` stores Certbot account data, renewal metadata, and the live certificate tree used during issuance and renewal.

## First Login
1. Open your browser and navigate to `http://your-server-ip:2030`.
2. Log in with the default credentials:
   - **Username**: `admin`
   - **Password**: `changeme`
3. **Important**: Change your password immediately in the user settings.

## Creating Your First Proxy Host
1. Go to the **Proxy Hosts** tab.
2. Click **Add Proxy Host**.
3. Enter your domain (e.g., `app.example.com`).
4. Enter the **Forward Host** (e.g., `192.168.1.10`) and **Forward Port** (e.g., `3000`).
5. Click **Save**.
6. Your application should now be accessible via `http://app.example.com`.

---
Next: [Configuration Guide](Configuration-Guide.md)
