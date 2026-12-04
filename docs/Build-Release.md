# Build & Release

How we build and release proxy-manager.

## Multi-stage Docker Build
We use a single `Dockerfile` with multiple stages to produce a slim production image. Base image versions are build arguments (`RUST_VERSION`, `NODE_VERSION`, `DEBIAN_RELEASE`), so they can be bumped in one place.

### Stage 1: Web UI Build (`web-builder`)
- Uses `node:24-alpine`.
- Runs `npm ci` (with a BuildKit npm cache) and `npm run build`.
- Outputs static files to `web/dist`.

### Stages 2-4: Server Build (`chef`, `planner`, `builder`)
- Uses `rust:1.100-slim-bookworm` (Rust 1.100, edition 2024). The builder uses the same Debian release as the runtime image so the binary links against the same glibc.
- Installs system dependencies (OpenSSL, pkg-config, clang, cmake).
- Uses [cargo-chef](https://github.com/LukeMathWalker/cargo-chef) so dependencies are compiled in their own cached layer, which is only rebuilt when `Cargo.toml` or `Cargo.lock` change.
- Builds the `proxy-manager` binary with `cargo build --release --locked`.

### Stage 5: Runtime Image
- Uses `debian:bookworm-slim` with Certbot and its DNS plugins.
- Copies the binary to `/app/proxy-manager` and the web UI into `/app/static`.
- Declares `/app/data` and `/etc/letsencrypt` as volumes, adds OCI labels, and a `HEALTHCHECK` against the dashboard on port 81.

The `.dockerignore` file keeps `target/`, `node_modules/`, `.git/` and local runtime data (`data/`, `letsencrypt/`, `logs/`, `.env`) out of the build context, so local databases and certificates are never copied into an image.

## Automated Releases
We use GitHub Actions to automate the build and push process:
1. **On Tag**: When a new version tag (e.g., `v1.2.3`) is pushed, a workflow is triggered.
2. **Build**: The Docker image is built for `amd64` and `arm64` architectures.
3. **Push**: The images are pushed to the GitHub Container Registry as `ghcr.io/rtlbd/proxy-manager`, tagged with the version, the short commit SHA, and `latest` for the default branch.

## Local Build
To build the image locally:
```bash
docker build -t proxy-manager:local .
```

## Versioning
We follow [Semantic Versioning (SemVer)](https://semver.org/):
- `MAJOR`: Incompatible API changes.
- `MINOR`: Functionality added in a backwards-compatible manner.
- `PATCH`: Backwards-compatible bug fixes.
