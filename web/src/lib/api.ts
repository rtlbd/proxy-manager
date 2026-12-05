const API_BASE = "/api";

export class ApiError extends Error {
  public status: number;
  /** Seconds to wait before trying again (429 Too Many Requests). */
  public retryAfter: number | null;
  constructor(status: number, message: string, retryAfter: number | null = null) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export const api = {
  getToken: () => localStorage.getItem("token"),
  
  setToken: (token: string) => localStorage.setItem("token", token),
  
  removeToken: () => localStorage.removeItem("token"),

  request: async (endpoint: string, options: RequestInit = {}) => {
    const token = api.getToken();
    const headers = {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    };

    const res = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });

    if (res.status === 401) {
      api.removeToken();
      window.location.href = "/"; // Force reload/redirect on 401
      throw new ApiError(401, "Unauthorized");
    }

    if (!res.ok) {
      // The server explains errors as { error, message }.
      let message = res.statusText;
      try {
        const body = await res.json();
        if (body && typeof body.message === "string") {
          message = body.message.replace(/^(Bad request|Forbidden|Resource not found|Configuration error|Too many requests): /, "");
        }
      } catch {
        // not JSON
      }
      const retryAfter = Number(res.headers.get("retry-after"));
      throw new ApiError(res.status, message, Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : null);
    }

    // Handle empty responses (like 204 No Content)
    if (res.status === 204) return null;

    // Check if response is JSON
    const contentType = res.headers.get("content-type");
    if (contentType && contentType.includes("application/json")) {
        return res.json();
    }
    
    return res.text();
  }
};

/** The server's explanation of a failed request, if it gave one. */
export function errorDetail(error: unknown): string {
  return error instanceof ApiError && error.status >= 400 && error.status < 500 ? error.message : "";
}
