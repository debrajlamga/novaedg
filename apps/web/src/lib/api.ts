export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const apiBase =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:3001";

async function fetchApi(
  path: string,
  init: RequestInit,
): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  const request = { ...init, headers, credentials: "include" as const };
  let response = await fetch(`${apiBase}/api/v1${path}`, request);
  if (
    response.status === 401 &&
    path !== "/auth/refresh" &&
    path !== "/auth/login" &&
    path !== "/auth/register"
  ) {
    const refreshed = await fetch(`${apiBase}/api/v1/auth/refresh`, {
      method: "POST",
      credentials: "include",
    });
    if (refreshed.ok) {
      response = await fetch(`${apiBase}/api/v1${path}`, request);
    }
  }
  return response;
}

async function apiError(response: Response): Promise<ApiError> {
  const body = await response.text();
  let message = `Request failed (${response.status})`;
  if (body) {
    try {
      const parsed: unknown = JSON.parse(body);
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        "error" in parsed &&
        typeof parsed.error === "object" &&
        parsed.error !== null &&
        "message" in parsed.error &&
        typeof parsed.error.message === "string"
      ) {
        message = parsed.error.message;
      }
    } catch {
      message = `Request failed (${response.status})`;
    }
  }
  return new ApiError(message, response.status);
}

export async function apiRequest<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const response = await fetchApi(path, init);
  if (!response.ok) throw await apiError(response);
  if (response.status === 204) return undefined as T;
  const result: unknown = await response.json();
  return result as T;
}

export async function apiBlob(path: string): Promise<Blob> {
  const response = await fetchApi(path, {});
  if (!response.ok) throw await apiError(response);
  return response.blob();
}

export function apiJson(method: string, value?: unknown): RequestInit {
  return {
    method,
    ...(value !== undefined ? { body: JSON.stringify(value) } : {}),
  };
}
