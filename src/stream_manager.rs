use crate::constants;
use crate::db::{self, DbPool};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

#[derive(Clone)]
pub struct StreamManager {
    pub db_pool: DbPool,
    // Map listen_port -> Task Handle
    pub tasks: Arc<Mutex<HashMap<u16, JoinHandle<()>>>>,
}

impl StreamManager {
    pub fn new(db_pool: DbPool) -> Self {
        Self {
            db_pool,
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Stops all active streams, reloads them from the database and starts them (used at server startup)
    pub async fn reload_streams(&self) {
        // 1. Stop all existing tasks
        {
            let mut tasks = self.tasks.lock().unwrap();
            for (_, handle) in tasks.drain() {
                handle.abort();
            }
        }
        tracing::info!("🔄 Reloading streams...");

        // 2. Load from the database and start
        match db::get_all_streams(&self.db_pool).await {
            Ok(streams) => {
                // Save the count before ownership of streams is moved
                let count = streams.len();

                for s in streams {
                    self.start_stream(
                        s.listen_port as u16,
                        &s.forward_host,
                        s.forward_port as u16,
                        &s.protocol,
                    )
                    .await;
                }
                // Use count here
                tracing::info!("✅ Loaded {} streams", count);
            }
            Err(e) => tracing::error!("❌ Failed to load streams from DB: {}", e),
        }
    }

    /// Start a single stream
    pub async fn start_stream(
        &self,
        listen_port: u16,
        forward_host: &str,
        forward_port: u16,
        protocol: &str,
    ) {
        // Stop it if the port is already running
        self.stop_stream(listen_port);

        let forward_addr = format!("{}:{}", forward_host, forward_port);
        let protocol = protocol.to_lowercase();
        let port_clone = listen_port;
        let fwd_clone = forward_addr.clone();

        tracing::info!(
            "▶️ Starting {} Stream: :{} -> {}",
            protocol.to_uppercase(),
            listen_port,
            forward_addr
        );

        let handle = if protocol == "udp" {
            tokio::spawn(async move {
                if let Err(e) = run_udp_proxy(port_clone, &fwd_clone).await {
                    tracing::error!("UDP Stream Error on {}: {}", port_clone, e);
                }
            })
        } else {
            // Default TCP
            tokio::spawn(async move {
                if let Err(e) = run_tcp_proxy(port_clone, &fwd_clone).await {
                    tracing::error!("TCP Stream Error on {}: {}", port_clone, e);
                }
            })
        };

        self.tasks.lock().unwrap().insert(listen_port, handle);
    }

    /// Stop a single stream
    pub fn stop_stream(&self, listen_port: u16) {
        let mut tasks = self.tasks.lock().unwrap();
        if let Some(handle) = tasks.remove(&listen_port) {
            handle.abort();
            tracing::info!("⏹️ Stopped Stream on port {}", listen_port);
        }
    }
}

/// TCP proxy implementation (bidirectional copy)
async fn run_tcp_proxy(listen_port: u16, forward_addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(format!("0.0.0.0:{}", listen_port)).await?;

    loop {
        let (mut inbound, client_addr) = listener.accept().await?;
        let target = forward_addr.to_string();

        tokio::spawn(async move {
            match TcpStream::connect(&target).await {
                Ok(mut outbound) => {
                    // Bidirectional data transfer
                    let res = timeout(
                        Duration::from_secs(constants::timeout::TCP_TIMEOUT_SECS),
                        tokio::io::copy_bidirectional(&mut inbound, &mut outbound),
                    )
                    .await;

                    match res {
                        Ok(Ok(_)) => {
                            tracing::debug!("TCP connection closed gracefully ({})", client_addr);
                        }
                        Ok(Err(e)) => {
                            tracing::debug!("TCP connection closed ({}: {})", client_addr, e);
                        }
                        Err(_) => {
                            tracing::debug!("TCP connection timed out ({})", client_addr);
                        }
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to connect to upstream {}: {}", target, e);
                }
            }
        });
    }
}

/// UDP proxy implementation (NAT table approach)
async fn run_udp_proxy(listen_port: u16, forward_addr: &str) -> std::io::Result<()> {
    // 1. Bind the listener socket
    let listener = Arc::new(UdpSocket::bind(format!("0.0.0.0:{}", listen_port)).await?);

    // 2. Client session tracking (client addr -> upstream socket)
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut buf = [0u8; constants::network::UDP_BUFFER_SIZE]; // Max UDP packet size

    loop {
        // Receive data from the client
        let (len, src_addr) = match listener.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("UDP recv error: {}", e);
                continue;
            }
        };

        let data = &buf[..len];

        // Keep the lock scope minimal so it is never held across an await
        // 1) First check whether a session exists (lock)
        let existing_socket = {
            let map = sessions.lock().unwrap();
            map.get(&src_addr).cloned()
        }; // Lock released here

        let upstream_socket = if let Some(socket) = existing_socket {
            socket
        } else {
            // 2) Otherwise create one (async work, done without the lock)
            // New client: create a new socket to the upstream (ephemeral port)
            let new_socket = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    tracing::error!("Failed to bind UDP upstream socket: {}", e);
                    continue;
                }
            };

            if let Err(e) = new_socket.connect(forward_addr).await {
                tracing::error!("Failed to connect UDP to {}: {}", forward_addr, e);
                continue;
            }

            // 3) Re-acquire the lock and store it (with a duplicate check)
            let mut map = sessions.lock().unwrap();
            // Another task may have created it in the meantime, so check again
            if let Some(s) = map.get(&src_addr) {
                s.clone()
            } else {
                map.insert(src_addr, new_socket.clone());

                // Response loop: upstream -> client
                let listener_clone = listener.clone();
                let upstream_clone = new_socket.clone();
                let src_addr_clone = src_addr;
                let sessions_clone = sessions.clone();

                tokio::spawn(async move {
                    let mut resp_buf = [0u8; constants::network::UDP_BUFFER_SIZE];
                    loop {
                        // End the session after one minute without a response (prevents leaks)
                        match timeout(
                            Duration::from_secs(constants::timeout::UDP_SESSION_TIMEOUT_SECS),
                            upstream_clone.recv(&mut resp_buf),
                        )
                        .await
                        {
                            Ok(Ok(n)) => {
                                // Send the received data back to the original client
                                if let Err(e) =
                                    listener_clone.send_to(&resp_buf[..n], src_addr_clone).await
                                {
                                    tracing::debug!("Failed to send UDP back to client: {}", e);
                                    break;
                                }
                            }
                            _ => {
                                // Timeout or error: clean up the session
                                tracing::debug!("UDP session timed out for {}", src_addr_clone);
                                sessions_clone.lock().unwrap().remove(&src_addr_clone);
                                break;
                            }
                        }
                    }
                });

                new_socket
            }
        };

        // Forward the data to the upstream
        if let Err(e) = upstream_socket.send(data).await {
            tracing::error!("Failed to forward UDP packet: {}", e);
        }
    }
}
