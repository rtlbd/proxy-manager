# proxy-manager Documentation

<img width="180" src="images/logo.svg" alt="proxy-manager logo" />

**proxy-manager** is a high-performance reverse proxy manager built with Rust (Pingora) and React. It provides a simple yet powerful interface to manage your web services with ease.

## 🚀 Quick Links

### User Guide
- [Getting Started](Getting-Started.md) - Install and set up your first proxy host
- [Features](Features.md) - Explore what proxy-manager can do
- [Configuration Guide](Configuration-Guide.md) - Detailed guide on configuring hosts, SSL, and more
- [Deployment](Deployment.md) - Best practices for production deployment
- [FAQ](FAQ.md) - Frequently asked questions and troubleshooting

### Developer Guide
- [Architecture](Architecture.md) - Deep dive into how it works
- [Development Setup](Development-Setup.md) - Set up your local development environment
- [API Documentation](API-Documentation.md) - Integrate with our REST API
- [Project Structure](Project-Structure.md) - Understand the codebase layout
- [Contributing Guide](Contributing-Guide.md) - Help us make it better

## ✨ Key Features
- **High Performance**: Built on Cloudflare's Pingora framework.
- **Zero-Downtime**: Update configurations without restarting the server.
- **Automated SSL**: HTTP-01 and DNS-01 (Wildcard) support via Let's Encrypt.
- **Forward**: domain redirects, TCP/UDP port forwarding with SNI routing, and DNS forwarding to DNS over TLS/HTTPS.
- **System**: OS, CPU, memory, disk and network usage at a glance.
- **Access Control**: IP whitelisting/blacklisting and Basic Auth.
- **Monitoring**: Real-time traffic stats and audit logs.
