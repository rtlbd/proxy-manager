# Project Structure

A guide to the directories and files in this repository.

## Root Directory
- `Cargo.toml` / `Cargo.lock`: Rust package manifest and lockfile.
- `src/`: Rust server source code.
- `web/`: React web UI source code.
- `docs/`: Documentation.
- `data/`: (Local only) SQLite database and certificates.
- `logs/`: (Local only) Access and error logs.
- `.env.example`: Template for `.env` with every setting (admin login, `JWT_SECRET`, ports, …). Copy it to `.env`, which is git-ignored.
- `docker-compose.yml`: Production Docker configuration.
- `docker-compose.dev.yml`: Local Docker build for development.
- `Dockerfile`: Multi-stage build for the full application.
- `.dockerignore`: Keeps build output and local data out of the Docker build context.

## Server Structure (`/src`)
- `main.rs`: Entry point. Initializes DB, API, and Proxy.
- `api/`: Axum API implementation.
    - `handlers/`: Logic for each API endpoint.
- `proxy/`: Pingora proxy logic.
    - `filters/`: Custom middleware for the proxy.
- `db/`: Database models and SQL queries using SQLx.
- `acme.rs`: SSL certificate automation logic.
- `state.rs`: Shared application state (ArcSwap).
- `tls_manager.rs`: SNI-based dynamic TLS certificate selection.
- `forward/`: Port forwards (TCP/UDP streams with SNI routing), the DNS forwarder (UDP, TCP, DoT and DoH upstreams), and `firewall.rs`, which allows the forwards' ports in the host firewall (ufw, iptables, nftables).
- `system.rs`: OS and resource usage snapshot for the System page.
- `tools/`: The diagnostic tools (DNS lookup, port check, HTTP tester, TLS inspector, Let's Encrypt pre-flight, route tester) and their per-user limits.
- `proxy/routing.rs`: Routing decisions shared by the proxy and the route tester.

## Web UI Structure (`/web/src`)
- `components/`: UI components, grouped by feature (hosts, forward, tools, system, access, dns, users, audit, dashboard) plus shared shadcn/ui primitives in `components/ui/`.
- `hooks/`: Custom React hooks (data fetching with TanStack Query).
- `lib/`: Utility functions and API client.
- `locales/`: UI translations (`en`, `bn`).
- `i18n.ts`: i18n setup.

## Key Files
- `Cargo.toml`: Server dependencies.
- `web/package.json`: Web UI dependencies.
- `data/data.db`: SQLite database schema and data.
- `src/constants.rs`: Application-wide constants (ports, timeouts).
