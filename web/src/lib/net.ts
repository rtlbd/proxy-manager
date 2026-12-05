/** Parses a port typed by the user; NaN when empty or out of range. */
export function parsePort(value: string): number {
  const n = Number(value);
  return value.trim() !== "" && Number.isInteger(n) && n >= 1 && n <= 65535 ? n : NaN;
}

/** `host:port`, with brackets around IPv6 addresses. */
export function hostPort(host: string, port: number | null) {
  const h = host.includes(":") ? `[${host}]` : host;
  return port === null ? h : `${h}:${port}`;
}
