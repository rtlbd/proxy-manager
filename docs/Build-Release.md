# Build & Release

How we build and release proxy-manager.

## Multi-stage Docker Build
We use a single `Dockerfile` with multiple stages to produce a small Alpine Linux production image. Versions are build arguments at the top of the file (`ALPINE_VERSION`, `NODE_VERSION`, `CARGO_CHEF_IMAGE`, `CERTBOT_VERSION`, `CERTBOT_DNS_HETZNER_VERSION`), so they can be bumped in one place.

### Stage 1: Web UI Build (`web-builder`)
- Uses `node:24-alpine3.25`.
- Runs `npm ci` (with a BuildKit npm cache) and `npm run build`.
- Outputs static files to `web/dist`.

### Stages 2-4: Server Build (`chef`, `planner`, `builder`)
- Uses `lukemathwalker/cargo-chef` on Rust 1.100 / Alpine (edition 2024), so cargo-chef does not have to be compiled on every build.
- Builds a **fully static musl binary**: OpenSSL is linked statically (`openssl-libs-static`, `OPENSSL_STATIC=1`) and symbols are stripped. Because the binary has no shared-library dependencies, the build image's Alpine release does not have to match the runtime release.
- [cargo-chef](https://github.com/LukeMathWalker/cargo-chef) compiles dependencies in their own cached layer, which is only rebuilt when `Cargo.toml` or `Cargo.lock` change.
- Builds the `proxy-manager` binary with `cargo build --release --locked`.

### Stage 5: Certbot (`certbot`)
- Uses `alpine:3.25` and installs Certbot and the DNS plugins (Cloudflare, Route53, DigitalOcean, Google, Hetzner) from PyPI into a virtualenv at `/opt/certbot`, pinned to `CERTBOT_VERSION` / `CERTBOT_DNS_HETZNER_VERSION`.

### Stage 6: Runtime Image
- Uses `alpine:3.25` with only `ca-certificates`, `python3` (for Certbot) and `tzdata`.
- Copies the Certbot virtualenv (`certbot` is on `PATH`), the binary to `/app/proxy-manager`, and the web UI into `/app/static`.
- Declares `/app/data` and `/etc/letsencrypt` as volumes, adds OCI labels, and a `HEALTHCHECK` against the dashboard on port 2030.

The `.dockerignore` file keeps `target/`, `node_modules/`, `.git/` and local runtime data (`data/`, `letsencrypt/`, `logs/`, `.env`) out of the build context, so local databases and certificates are never copied into an image.

## Automated Releases
Releases are automated with [release-please](https://github.com/googleapis/release-please) and GitHub Actions:

1. **Commits**: Every merge to `main` is read by release-please. Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `feat!:` …), which the PR title check enforces.
2. **Release PR**: release-please opens (and keeps updating) a release PR that bumps the version in `Cargo.toml`, `web/package.json` and `.github/version.json`.
3. **Release**: Merging that PR creates the `vX.Y.Z` tag and GitHub Release.
4. **Docker image**: The release workflow then builds the image for `amd64` and `arm64` (each natively, on its own GitHub runner, in parallel) and pushes it to the GitHub Container Registry as `ghcr.io/rtlbd/proxy-manager:X.Y.Z`. Every push to `main` also publishes `latest` and a short-SHA tag.

Configuration lives in `.github/`:
- `.github/release.json`: release-please settings (release type, which files carry the version, changelog disabled).
- `.github/version.json`: the current released version, maintained by release-please.

> **One-time repository setting:** release-please needs permission to open PRs. In the repository's **Settings → Actions → General → Workflow permissions**, enable **Allow GitHub Actions to create and approve pull requests**.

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
