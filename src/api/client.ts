const rawBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/+$/, '');
export const API_BASE_URL = rawBaseUrl.endsWith('/api')
  ? rawBaseUrl.slice(0, -4)
  : rawBaseUrl;

export type ApiDiagnosticCategory =
  | 'http_401'
  | 'cors_error'
  | 'network_error'
  | 'backend_5xx'
  | 'http_error'
  | 'invalid_response';

export interface ApiErrorOptions {
  status?: number;
  code?: string;
  category?: ApiDiagnosticCategory;
  isNetworkError?: boolean;
  requestUrl?: string;
  diagnosticTitle?: string;
  diagnosticHint?: string;
  responseSnippet?: string;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly category: ApiDiagnosticCategory;
  readonly isNetworkError: boolean;
  readonly requestUrl: string;
  readonly diagnosticTitle: string;
  readonly diagnosticHint: string;
  readonly responseSnippet?: string;

  constructor(message: string, options: ApiErrorOptions = {}) {
    super(message);
    this.name = 'ApiClientError';
    this.status = options.status ?? 0;
    this.code = options.code ?? 'API_ERROR';
    this.category = options.category ?? 'http_error';
    this.isNetworkError = options.isNetworkError ?? false;
    this.requestUrl = options.requestUrl ?? '';
    this.diagnosticTitle = options.diagnosticTitle ?? 'API Request Failed';
    this.diagnosticHint = options.diagnosticHint ?? '';
    this.responseSnippet = options.responseSnippet;
  }
}

export function getApiTargetLabel(): string {
  if (API_BASE_URL) {
    return API_BASE_URL;
  }
  return 'Same-origin /api proxy (Vite dev)';
}

function resolveRequestUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE_URL}${normalizedPath}`;
}

function formatDisplayUrl(requestUrl: string): string {
  if (typeof window === 'undefined') {
    return requestUrl;
  }
  try {
    return new URL(requestUrl, window.location.origin).toString();
  } catch {
    return requestUrl;
  }
}

function isCrossOriginTarget(baseUrl: string): boolean {
  if (!baseUrl || typeof window === 'undefined') {
    return false;
  }
  try {
    const resolved = new URL(baseUrl, window.location.origin);
    return resolved.origin !== window.location.origin;
  } catch {
    return false;
  }
}

async function probeCrossOriginReachability(baseUrl: string): Promise<boolean> {
  if (typeof fetch !== 'function' || !baseUrl) {
    return false;
  }
  const controller =
    typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer =
    controller !== null
      ? setTimeout(() => controller.abort(), 3500)
      : null;

  try {
    await fetch(`${baseUrl}/api/health`, {
      method: 'GET',
      mode: 'no-cors',
      cache: 'no-store',
      signal: controller?.signal,
    });
    // An opaque response resolves only when TCP/TLS + HTTP succeeded,
    // indicating the earlier CORS-mode fetch failed due to CORS policy.
    return true;
  } catch {
    return false;
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

function extractBodyMessage(
  rawText: string,
  contentType: string,
): {message: string | null; code: string | null; snippet: string | undefined} {
  const trimmed = rawText.trim();
  const snippet = trimmed ? trimmed.slice(0, 240) : undefined;

  if (!trimmed) {
    return {message: null, code: null, snippet: undefined};
  }

  const looksJson =
    contentType.includes('application/json') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[');

  if (looksJson) {
    try {
      const body = JSON.parse(trimmed) as Record<string, unknown>;
      const errorField = body?.error;
      if (typeof errorField === 'string' && errorField.trim()) {
        return {message: errorField.trim(), code: null, snippet};
      }
      if (errorField && typeof errorField === 'object') {
        const errObj = errorField as Record<string, unknown>;
        if (errObj.message) {
          return {
            message: String(errObj.message),
            code: errObj.code ? String(errObj.code) : null,
            snippet,
          };
        }
      }
      if (body?.detail) {
        return {
          message:
            typeof body.detail === 'string'
              ? body.detail
              : JSON.stringify(body.detail),
          code: null,
          snippet,
        };
      }
      if (typeof body?.message === 'string' && body.message.trim()) {
        return {message: body.message.trim(), code: null, snippet};
      }
    } catch {
      // Fall through to plain text handling
    }
  }

  return {message: null, code: null, snippet};
}

export async function apiRequest<T>(
  path: string,
  init?: RequestInit,
): Promise<T> {
  const requestUrl = resolveRequestUrl(path);
  const displayUrl = formatDisplayUrl(requestUrl);
  let response: Response;

  try {
    response = await fetch(requestUrl, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    if (isCrossOriginTarget(API_BASE_URL)) {
      const serverReachableNoCors = await probeCrossOriginReachability(API_BASE_URL);
      if (serverReachableNoCors) {
        const origin =
          typeof window !== 'undefined' ? window.location.origin : 'this frontend origin';
        throw new ApiClientError(
          `Browser blocked the cross-origin response from ${displayUrl} due to CORS policy.`,
          {
            status: 0,
            code: 'CORS_BLOCKED',
            category: 'cors_error',
            isNetworkError: true,
            requestUrl: displayUrl,
            diagnosticTitle: 'CORS Policy Blocked',
            diagnosticHint: `The FastAPI server is reachable, but it did not return Access-Control-Allow-Origin for ${origin}. Add this origin to CORS_ORIGINS (or CORS_ORIGIN_REGEX) on the backend and restart.`,
          },
        );
      }
    }

    throw new ApiClientError(
      API_BASE_URL
        ? `Network request to ${displayUrl} failed (DNS, TLS, offline, or backend down).`
        : `Unable to reach the CyberRecall FastAPI backend via ${displayUrl}. Ensure the FastAPI server is running or configure VITE_API_BASE_URL.`,
      {
        status: 0,
        code: 'NETWORK_UNREACHABLE',
        category: 'network_error',
        isNetworkError: true,
        requestUrl: displayUrl,
        diagnosticTitle: 'Network Failure — Backend Unreachable',
        diagnosticHint: API_BASE_URL
          ? `Verify that ${API_BASE_URL} is running and publicly reachable over HTTPS.`
          : 'Start FastAPI locally on port 8000 (or set VITE_API_BASE_URL to your deployed FastAPI URL before building).',
      },
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  const isJson = contentType.includes('application/json');
  const rawBodyText = await response.text();
  const parsed = extractBodyMessage(rawBodyText, contentType);

  if (!response.ok) {
    const serverMessage =
      parsed.message ?? `Request failed with status ${response.status}`;

    if (response.status === 401) {
      const isAiStudioControlPlane401 =
        !API_BASE_URL &&
        (rawBodyText.includes('Missing Authorization header') ||
          serverMessage.includes('Missing Authorization header'));

      throw new ApiClientError(
        isAiStudioControlPlane401
          ? `HTTP 401 from ${displayUrl}: "${serverMessage}". Relative /api requests hit the AI Studio port 8000 control-plane service instead of CyberRecall's FastAPI backend.`
          : `HTTP 401 Unauthorized from ${displayUrl}: ${serverMessage}`,
        {
          status: 401,
          code: isAiStudioControlPlane401
            ? 'HTTP_401_PROXY_TARGET'
            : 'HTTP_401_UNAUTHORIZED',
          category: 'http_401',
          isNetworkError: false,
          requestUrl: displayUrl,
          diagnosticTitle: isAiStudioControlPlane401
            ? 'HTTP 401 — Port 8000 Proxy Intercepted by Runtime Control Plane'
            : 'HTTP 401 Unauthorized',
          diagnosticHint: isAiStudioControlPlane401
            ? 'Set VITE_API_BASE_URL to your public FastAPI backend URL and rebuild, or set VITE_DEV_PROXY_TARGET if running FastAPI locally on an alternate port.'
            : 'Check whether your deployed FastAPI service (e.g. Cloud Run) requires IAM authentication; public frontend traffic requires --allow-unauthenticated on the backend service.',
          responseSnippet: parsed.snippet,
        },
      );
    }

    if (response.status >= 500 && response.status < 600) {
      const isGateway = response.status === 502 || response.status === 504;
      throw new ApiClientError(
        isGateway
          ? `Backend gateway error (HTTP ${response.status}) from ${displayUrl}. Upstream FastAPI service is not responding.`
          : `FastAPI backend error (HTTP ${response.status}) from ${displayUrl}: ${serverMessage}`,
        {
          status: response.status,
          code: isGateway ? 'BACKEND_5XX_GATEWAY' : `HTTP_${response.status}`,
          category: 'backend_5xx',
          isNetworkError: isGateway,
          requestUrl: displayUrl,
          diagnosticTitle: isGateway
            ? `Backend ${response.status} Gateway Error`
            : `Backend ${response.status} Server Error`,
          diagnosticHint: isGateway
            ? 'The reverse proxy or Vite dev proxy could not connect to the FastAPI process. Verify FastAPI is running on the configured target.'
            : 'FastAPI handled the request but threw an internal error. Inspect backend uvicorn logs for the stack trace.',
          responseSnippet: parsed.snippet,
        },
      );
    }

    const isMissingApiRoute = response.status === 404 && !API_BASE_URL;
    throw new ApiClientError(serverMessage, {
      status: response.status,
      code: parsed.code ?? `HTTP_${response.status}`,
      category: 'http_error',
      isNetworkError: false,
      requestUrl: displayUrl,
      diagnosticTitle: `HTTP ${response.status} Error`,
      diagnosticHint: isMissingApiRoute
        ? 'No API route matched on the frontend origin. Set VITE_API_BASE_URL to your public FastAPI backend URL for deployed builds.'
        : '',
      responseSnippet: parsed.snippet,
    });
  }

  if (!isJson) {
    const looksHtml =
      contentType.includes('text/html') ||
      rawBodyText.trim().toLowerCase().startsWith('<!doctype html');
    throw new ApiClientError(
      looksHtml
        ? `Received HTML instead of JSON from ${displayUrl}. Requests are hitting the frontend static server instead of FastAPI.`
        : `Unexpected non-JSON response (${contentType || 'unknown content-type'}) received from ${displayUrl}.`,
      {
        status: response.status,
        code: 'INVALID_RESPONSE',
        category: 'invalid_response',
        isNetworkError: false,
        requestUrl: displayUrl,
        diagnosticTitle: 'Non-JSON API Response',
        diagnosticHint:
          'Configure VITE_API_BASE_URL to point directly to your FastAPI backend URL (not the static frontend origin).',
        responseSnippet: parsed.snippet,
      },
    );
  }

  try {
    return JSON.parse(rawBodyText) as T;
  } catch {
    throw new ApiClientError(
      `Malformed JSON response received from ${displayUrl}.`,
      {
        status: response.status,
        code: 'INVALID_RESPONSE',
        category: 'invalid_response',
        isNetworkError: false,
        requestUrl: displayUrl,
        diagnosticTitle: 'Malformed JSON API Response',
        diagnosticHint:
          'Verify that the endpoint points to the CyberRecall FastAPI service rather than an HTML or proxy error page.',
        responseSnippet: parsed.snippet,
      },
    );
  }
}
