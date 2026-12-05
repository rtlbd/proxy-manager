# Development Setup

Follow these instructions to set up a local development environment.

## Prerequisites
- **Rust 1.100+**: Install via [rustup](https://rustup.rs/) (`rustup update stable`). The crate uses edition 2024.
- **Node.js 22+ & npm**: For the web UI.
- **SQLite3**: For the database.
- **Certbot**: (Optional) Required for testing SSL generation locally.

## Repository Structure
- `/src`: Rust source code (the Cargo package lives at the repository root).
- `/web`: React web UI source code.
- `/data`: Default directory for database and certificates (ignored by git).

## Server Setup
1. Work from the repository root (where `Cargo.toml` is).
2. Create a `.env` file from the template (optional, defaults are used) and adjust it, e.g. `RUST_LOG=debug`:
   ```bash
   cp .env.example .env
   ```
3. Run the server:
   ```bash
   cargo run
   ```
   The server will listen on:
   - `0.0.0.0:2030` for API/Dashboard.
   - `0.0.0.0:8080` for HTTP Proxy.
   - `0.0.0.0:443` for HTTPS Proxy.

## Web UI Setup
1. Navigate to the web directory:
   ```bash
   cd web
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the development server:
   ```bash
   npm run dev
   ```
4. Access the dashboard at `http://localhost:5173`. The Vite dev server is configured to proxy `/api` requests to `localhost:2030`.

## Testing
These are the checks CI runs on every pull request.

### Server
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

### Web UI
```bash
cd web
npm run lint
npm run build
```

### Dependency audit
```bash
cargo install cargo-deny --locked   # once
cargo deny check advisories         # uses deny.toml
cd web && npm audit --omit=dev
```

### Docker Build Test
```bash
docker compose -f docker-compose.dev.yml up --build
```

## Tips
- **Database**: You can use any SQLite browser to inspect `data/data.db`.
- **Logs**: Server logs are printed to stdout and also saved in `logs/`.
- **Pingora**: Note that Pingora might require specific permissions to bind to low ports (like 443). For local dev, we use 8080.

---
Next: [API Documentation](API-Documentation.md)
