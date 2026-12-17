const rawBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? '').trim();
export const API_BASE_URL = rawBaseUrl.replace(/\/+$/, '');

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly isNetworkError: boolean;

  constructor(
    message: string,
    options: {status?: number; code?: string; isNetworkError?: boolean} = {},
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = options.status ?? 0;
    this.code = options.code ?? 'API_ERROR';
    this.isNetworkError = options.isNetworkError ?? false;
  }
}

export async function apiRequest<T>(
  path: string,
  init?: RequestInit,
): Promise<T> {
  const url = `${API_BASE_URL}${path}`;
  let response: Response;

  try {
    response = await fetch(url, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new ApiClientError(
      'Unable to reach the CyberRecall FastAPI backend. Ensure uvicorn is running on port 8000.',
      {status: 0, code: 'NETWORK_UNREACHABLE', isNetworkError: true},
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  const isJson = contentType.includes('application/json');

  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;
    let code = `HTTP_${response.status}`;

    if (isJson) {
      try {
        const body = await response.json();
        if (body?.error?.message) {
          message = String(body.error.message);
          code = String(body.error.code ?? code);
        } else if (body?.detail) {
          message =
            typeof body.detail === 'string'
              ? body.detail
              : JSON.stringify(body.detail);
        }
      } catch {
        // Keep HTTP fallback message
      }
    }

    const isProxyFailure = response.status === 502 || response.status === 504;
    throw new ApiClientError(
      isProxyFailure
        ? 'FastAPI backend is not responding on port 8000. Start the backend server to enable live persistence.'
        : message,
      {
        status: response.status,
        code: isProxyFailure ? 'BACKEND_UNAVAILABLE' : code,
        isNetworkError: isProxyFailure,
      },
    );
  }

  if (!isJson) {
    throw new ApiClientError(
      'Unexpected non-JSON response received from API.',
      {status: response.status, code: 'INVALID_RESPONSE'},
    );
  }

  return (await response.json()) as T;
}
