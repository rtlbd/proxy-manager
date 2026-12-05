# FAQ & Troubleshooting

Common questions and issues.

## General Questions

### How does zero-downtime reloading work?
We use `ArcSwap` to manage the proxy configuration. When you make a change in the dashboard, the backend updates the SQLite database and then atomically swaps the in-memory configuration. The Pingora proxy handles the next request using the new configuration without dropping any active connections.

### Can I use this instead of Nginx Proxy Manager?
Yes! proxy-manager is a modern alternative written in Rust. It's designed to be faster, more memory-efficient, and easier to extend.

## Troubleshooting

### Why is my SSL certificate not generating?
1. **HTTP-01**: Ensure your domain points to your server's public IP and port 80 is open.
2. **HTTP-01**: Make sure port 80 reaches proxy-manager's HTTP listener. In bridge mode that means mapping `80:8080`; in host mode it means nothing else can be bound to port 80.
3. **HTTP-01**: Persist `/etc/letsencrypt` as well as `/app/data`, or Certbot renewal state can be lost after a container restart.
4. **DNS-01**: Check your DNS Provider credentials. Ensure the API token has permissions to edit TXT records.
5. **Logs**: Check the logs in the dashboard or run `docker logs proxy-manager` to see detailed error messages from Certbot.

### I forgot my admin password. How can I reset it?
Currently, password reset is available via the database.
1. Access the SQLite database: `sqlite3 data/data.db`
2. Update the password hash for the admin user (requires manual hash generation or using a tool).
*Future updates will include a CLI tool for password resets.*

### Can I forward plain DNS (port 53) to a DNS over TLS server?
Yes, with **Forward → DNS**: listen on 53 (UDP + TCP) and choose **DNS over TLS** as the upstream. A **Forward → Port** stream from 53 to 853 does not work for ordinary clients, because it copies bytes without changing the protocol: the client would have to speak TLS itself.

### Should I turn on health checks for a port forward?
For web, TLS and most services, yes: a dead destination is found within seconds and skipped. For **MySQL/MariaDB** keep them **Off**: each check is a connection that sends nothing, and after `max_connect_errors` of them (100 by default) MySQL blocks proxy-manager's address. SSH and some mail servers log every such connection. With checks off, the health still comes from real connections: a destination that refuses them is marked down and skipped.

### I get no Telegram alerts
Click **Send test** in Settings: the message says what Telegram answered (for example `Unauthorized` for a wrong token, or `chat not found` when you have not written to the bot yet). The server must be able to reach `api.telegram.org`. Alerts are sent only when **Send alerts** is on and something changes (up ↔ down), not for every failed check.

### A forward shows "Error" or cannot be saved
The port is probably used by another program (on port 53, often `systemd-resolved`), or it is below 1024 and proxy-manager has no permission to use it. The message says which. When saving fails, the old forward on that port keeps running.

### Port 80/443 is already in use
This usually happens if another web server is running. Stop any existing Nginx, Apache, or Traefik services before starting proxy-manager.

### High CPU/Memory Usage
Pingora is very efficient. If you see high usage:
- Check the `access.log` for a possible DDoS attack.
- Verify if any upstream services are slow or timing out, causing connection pile-ups.
- Check the `RUST_LOG` level; `debug` or `trace` can impact performance.

---
Still have questions? Open an issue on [GitHub](https://github.com/rtlbd/proxy-manager/issues).
