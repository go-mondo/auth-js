import {
  type QueryKey,
  type UseQueryOptions,
  type UseQueryResult,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { getPublicAccessTokenRoute } from '../config/routes';
import { FetchAccessTokenError } from '../errors/client';
import type {
  AccessTokenResult,
  GetAccessTokenOptions,
} from '../oauth/access-token';
import {
  type AuthStateChangeSource,
  getAuthGeneration,
  isCurrentAuthGeneration,
  isLogoutPending,
  markTokenAcquired,
  notifySessionTerminated,
  subscribeAuthCache,
  subscribeAuthStateChange,
} from './auth-sync';
import {
  useAuthQuerySync,
  useAuthResult,
  useAuthSelectionOptions,
} from './query-sync';

/**
 * Options for fetching an access token from browser code.
 */
export type FetchAccessTokenOptions = GetAccessTokenOptions & {
  /**
   * Mounted access-token route. Defaults to `/auth/access-token`.
   */
  route?: string;

  /**
   * Additional fetch options merged with `credentials: "same-origin"`.
   */
  request?: RequestInit;
};

/**
 * Access-token provider for imperative browser API clients.
 */
export type AccessTokenProvider = {
  /**
   * Returns a cached access token when it is still fresh, otherwise calls the
   * mounted access-token route and stores the result.
   */
  getAccessToken: (
    options?: FetchAccessTokenOptions,
  ) => Promise<AccessTokenResult>;

  /**
   * Clears the cached entry for the provided route, scopes, and resource.
   * Clears every cached entry when no options are provided.
   *
   * Any in-flight request started before `clear` will not repopulate the cache
   * when it settles.
   */
  clear: (
    options?: Pick<FetchAccessTokenOptions, 'resource' | 'route' | 'scopes'>,
  ) => void;

  /**
   * Clears every cached entry and invalidates any in-flight cache fills.
   */
  clearAll: () => void;

  /**
   * Unsubscribes this provider from cross-tab auth invalidation events.
   */
  dispose: () => void;
};

/**
 * Default TanStack Query key used by {@link useAccessToken}.
 */
export type UseAccessTokenQueryKey = readonly [
  'mondo-auth',
  'access-token',
  string,
  string | undefined,
  boolean | undefined,
  number | undefined,
  string | undefined,
];

/**
 * Options accepted by {@link useAccessToken}.
 *
 * The hook owns `queryFn` and ignores `placeholderData` so credentials from
 * another key cannot appear during a fetch or after logout. Pass `queryKey`
 * here to override the default key.
 */
export type UseAccessTokenOptions<
  TData = AccessTokenResult,
  TQueryKey extends QueryKey = UseAccessTokenQueryKey,
> = FetchAccessTokenOptions &
  Omit<
    UseQueryOptions<AccessTokenResult, Error, TData, TQueryKey>,
    'queryFn' | 'queryKey'
  > & {
    /**
     * TanStack Query key. Defaults to route, scopes, refresh, refresh skew,
     * and resource.
     */
    queryKey?: TQueryKey;
  };

/**
 * Fetches a current access token from the mounted access-token route.
 *
 * The server reads the local sealed session and refreshes the token when
 * needed, when `refresh` is true, when requested scopes are missing, or when a
 * `resource` is requested.
 */
export async function fetchAccessToken(
  options: FetchAccessTokenOptions = {},
): Promise<AccessTokenResult> {
  return fetchAccessTokenInternal(options);
}

// `throwIfCancelled` drops the result of a request that was left to finish.
async function fetchAccessTokenInternal(
  options: FetchAccessTokenOptions,
  source?: AuthStateChangeSource,
  throwIfCancelled = () => options.request?.signal?.throwIfAborted(),
): Promise<AccessTokenResult> {
  const {
    refresh,
    refreshBeforeExpiresIn,
    request,
    resource,
    route = getPublicAccessTokenRoute(),
    scopes,
  } = options;
  const body = getRequestBody({
    refresh,
    refreshBeforeExpiresIn,
    resource,
    scopes,
  });
  const headers = new Headers(request?.headers);

  if (body && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }

  // Keep cross-tab auth listeners attached for the duration of standalone
  // requests so remote logout or identity-change events advance authGeneration
  // even when no hook or AccessTokenProvider is subscribed in this tab.
  const unsubscribe = subscribeAuthStateChange(() => {});
  try {
    const startGeneration = getAuthGeneration();
    const startedDuringLogout = isLogoutPending();
    const response = await fetch(route, {
      ...request,
      body: body ? JSON.stringify(body) : request?.body,
      credentials: 'same-origin',
      headers,
      method: body ? 'POST' : request?.method,
    });

    throwIfCancelled();
    if (!isCurrentAuthGeneration(startGeneration)) {
      throw createSupersededTokenError();
    }

    if (!response.ok) {
      const { status, rawError, message } =
        await getFetchAccessTokenErrorDetails(response);
      throwIfCancelled();
      if (!isCurrentAuthGeneration(startGeneration)) {
        throw createSupersededTokenError();
      }
      if (isTerminalSessionFailure(status, rawError)) {
        // Only ERR_MISSING_SESSION confirms the local session cookies are gone;
        // ERR_INVALID_REFRESH_TOKEN can coexist with a still-valid session cookie
        // during a pending logout and must NOT clear logoutPending.
        notifySessionTerminated(source, {
          sessionMissing: rawError === 'ERR_MISSING_SESSION',
        });
      }
      throw new FetchAccessTokenError(status, rawError, message);
    }

    const token = (await response.json()) as AccessTokenResult;
    throwIfCancelled();
    if (
      startedDuringLogout ||
      isLogoutPending() ||
      !isCurrentAuthGeneration(startGeneration)
    ) {
      throw createSupersededTokenError();
    }
    markTokenAcquired();
    return token;
  } finally {
    unsubscribe();
  }
}

function createSupersededTokenError(): FetchAccessTokenError {
  return new FetchAccessTokenError(
    0,
    'ERR_AUTH_STATE_CHANGED',
    'Authentication state changed during token fetch.',
  );
}

/**
 * Creates an in-memory access-token cache for imperative browser API clients.
 *
 * Cached tokens are kept only in memory, expire from the returned `expiresAt`
 * value, share one in-flight `/auth/access-token` request across concurrent
 * callers, let that request finish when a caller's `request.signal` aborts
 * (its response may carry a rotated refresh token), never let a pending request started before `clear`/`clearAll`
 * repopulate a cleared cache, and automatically clear when logout, terminal
 * session failures, or identity change events occur in this or another tab.
 */
export function createAccessTokenProvider(
  defaultOptions: FetchAccessTokenOptions = {},
): AccessTokenProvider {
  const entries = new Map<string, AccessTokenCacheEntry>();
  const keyGenerations = new Map<string, number>();
  let globalGeneration = 0;
  let cacheGeneration = getAuthGeneration();

  const clearAllEntries = () => {
    globalGeneration += 1;
    entries.clear();
    keyGenerations.clear();
  };

  // A query observer may read this provider before its subscription runs.
  // Invalidate once so that a fresh request started by that read survives.
  const syncGeneration = () => {
    const generation = getAuthGeneration();
    if (generation === cacheGeneration) return;
    cacheGeneration = generation;
    clearAllEntries();
  };
  const unsubscribe = subscribeAuthCache(syncGeneration);

  const loadAccessToken = (options: FetchAccessTokenOptions) => {
    const key = getAccessTokenCacheKey(options);
    const startGlobalGeneration = globalGeneration;
    const startKeyGeneration = keyGenerations.get(key) ?? 0;
    const startAuthGeneration = getAuthGeneration();

    const promise = fetchAccessToken({
      ...options,
      request: detachRequest(options.request),
    }).then(
      (token) => {
        const isCurrentGeneration =
          globalGeneration === startGlobalGeneration &&
          (keyGenerations.get(key) ?? 0) === startKeyGeneration &&
          isCurrentAuthGeneration(startAuthGeneration) &&
          entries.get(key)?.promise === promise;

        if (isCurrentGeneration) {
          entries.set(key, { token });
        }
        if ((keyGenerations.get(key) ?? 0) === startKeyGeneration) {
          keyGenerations.delete(key);
        }
        return token;
      },
      (error) => {
        if (
          isCurrentAuthGeneration(startAuthGeneration) &&
          error instanceof FetchAccessTokenError &&
          isTerminalSessionFailure(error.status, error.rawError)
        ) {
          clearAllEntries();
        } else if (entries.get(key)?.promise === promise) {
          entries.delete(key);
        }
        if ((keyGenerations.get(key) ?? 0) === startKeyGeneration) {
          keyGenerations.delete(key);
        }

        throw error;
      },
    );

    entries.set(key, { promise, startedAt: Date.now() });
    return promise;
  };

  return {
    getAccessToken(options = {}) {
      syncGeneration();
      const mergedOptions = mergeFetchAccessTokenOptions(
        defaultOptions,
        options,
      );
      const callerSignal = mergedOptions.request?.signal;
      if (callerSignal?.aborted) {
        return Promise.reject(abortErrorFromSignal(callerSignal));
      }

      const key = getAccessTokenCacheKey(mergedOptions);
      const entry = entries.get(key);

      if (
        mergedOptions.refresh !== true &&
        entry?.token &&
        canUseCachedAccessToken(entry.token, mergedOptions)
      ) {
        return Promise.resolve(entry.token);
      }

      const shared =
        mergedOptions.refresh !== true &&
        Date.now() - (entry?.startedAt ?? 0) < SHARED_REQUEST_MAX_AGE_MS
          ? entry?.promise
          : undefined;
      return rejectOnAbort(
        shared ?? loadAccessToken(mergedOptions),
        callerSignal,
      );
    },

    clear(options) {
      if (!options) {
        clearAllEntries();
        return;
      }

      const key = getAccessTokenCacheKey(
        mergeFetchAccessTokenOptions(defaultOptions, options),
      );
      if (entries.get(key)?.promise) {
        keyGenerations.set(key, (keyGenerations.get(key) ?? 0) + 1);
      }
      entries.delete(key);
    },

    clearAll() {
      clearAllEntries();
    },

    dispose() {
      unsubscribe();
      clearAllEntries();
    },
  };
}

/**
 * TanStack Query hook for a current access token.
 *
 * Apps must provide a `QueryClientProvider` above this hook. The hook calls the
 * app's local access-token endpoint; refresh tokens never leave the server.
 * Invalidations are coordinated once per `(QueryClient, queryKey)` across
 * mounted, disabled, and unmounted queries.
 */
export function useAccessToken<
  TData = AccessTokenResult,
  TQueryKey extends QueryKey = UseAccessTokenQueryKey,
>(
  options: UseAccessTokenOptions<TData, TQueryKey> = {},
): UseQueryResult<TData, Error> {
  const {
    queryKey,
    refresh,
    refreshBeforeExpiresIn,
    request,
    resource,
    route = getPublicAccessTokenRoute(),
    scopes,
    ...queryOptions
  } = options;

  const resolvedQueryKey = (queryKey ??
    ([
      'mondo-auth',
      'access-token',
      route,
      normalizeScopes(scopes),
      refresh,
      refreshBeforeExpiresIn,
      resource,
    ] satisfies UseAccessTokenQueryKey)) as TQueryKey;

  const queryClient = useQueryClient();
  const { queryHash, structuralSharing } = useAuthQuerySync(
    queryClient,
    resolvedQueryKey,
    'access-token',
    queryOptions,
  );
  const defaults = queryClient.defaultQueryOptions?.({
    queryKey: resolvedQueryKey,
  });
  const select =
    queryOptions.select ??
    (defaults?.select as UseAccessTokenOptions<TData, TQueryKey>['select']);
  const selection = useAuthSelectionOptions(
    select,
    queryOptions.notifyOnChangeProps ?? defaults?.notifyOnChangeProps,
  );
  const result = useQuery({
    queryKey: resolvedQueryKey,
    queryFn: async (context?: { signal?: AbortSignal }) => {
      const callerSignal = request?.signal;
      callerSignal?.throwIfAborted();
      return rejectOnAbort(
        fetchAccessTokenInternal(
          {
            refresh,
            refreshBeforeExpiresIn,
            request: detachRequest(request),
            resource,
            route,
            scopes,
          },
          { queryClient, queryHash },
          () => {
            callerSignal?.throwIfAborted();
            // Read TanStack's signal only once a response is here. Reading it
            // earlier makes an unmount cancel the query, and the next mount
            // would then spend the same refresh token a second time.
            context?.signal?.throwIfAborted();
          },
        ),
        callerSignal,
      );
    },
    ...queryOptions,
    ...selection,
    structuralSharing,
    initialData: undefined,
    placeholderData: undefined,
  } as UseQueryOptions<AccessTokenResult, Error, TData, TQueryKey>);
  return useAuthResult(
    result,
    Boolean(select),
    queryClient,
    queryHash,
    queryOptions.throwOnError,
  );
}

function isTerminalSessionFailure(
  status: number,
  rawError: string | undefined,
): boolean {
  return (
    status === 401 &&
    (rawError === 'ERR_MISSING_SESSION' ||
      rawError === 'ERR_INVALID_REFRESH_TOKEN')
  );
}

function getRequestBody(options: GetAccessTokenOptions) {
  if (
    options.refresh === undefined &&
    options.refreshBeforeExpiresIn === undefined &&
    options.resource === undefined &&
    options.scopes === undefined
  ) {
    return undefined;
  }

  return options;
}

type AccessTokenCacheEntry = {
  token?: AccessTokenResult;
  promise?: Promise<AccessTokenResult>;
  /** When `promise` was requested, in epoch milliseconds. */
  startedAt?: number;
};

function mergeFetchAccessTokenOptions(
  defaultOptions: FetchAccessTokenOptions,
  options: FetchAccessTokenOptions,
): FetchAccessTokenOptions {
  const request = mergeRequestInit(defaultOptions.request, options.request);

  return {
    ...defaultOptions,
    ...options,
    request,
  };
}

function mergeRequestInit(
  defaultRequest: RequestInit | undefined,
  request: RequestInit | undefined,
): RequestInit | undefined {
  if (!defaultRequest && !request) {
    return undefined;
  }

  return {
    ...defaultRequest,
    ...request,
    headers: mergeHeaders(defaultRequest?.headers, request?.headers),
  };
}

function mergeHeaders(
  defaultHeaders: HeadersInit | undefined,
  headers: HeadersInit | undefined,
): Headers | undefined {
  if (!defaultHeaders && !headers) {
    return undefined;
  }

  const mergedHeaders = new Headers(defaultHeaders);
  new Headers(headers).forEach((value, key) => {
    mergedHeaders.set(key, value);
  });

  return mergedHeaders;
}

function canUseCachedAccessToken(
  token: AccessTokenResult,
  options: GetAccessTokenOptions,
): boolean {
  if (
    typeof token.expiresAt !== 'number' ||
    !Number.isFinite(token.expiresAt)
  ) {
    return false;
  }
  const skew = options.refreshBeforeExpiresIn ?? 60;
  return token.expiresAt > Math.floor(Date.now() / 1000) + skew;
}

function getAccessTokenCacheKey(
  options: Pick<FetchAccessTokenOptions, 'resource' | 'route' | 'scopes'>,
) {
  return JSON.stringify([
    options.route ?? getPublicAccessTokenRoute(),
    normalizeScopes(options.scopes),
    options.resource,
  ]);
}

async function getFetchAccessTokenErrorDetails(
  response: Response,
): Promise<{ status: number; rawError: string | undefined; message: string }> {
  const payload = (await readJson(response)) as
    | { error?: unknown; error_description?: unknown }
    | undefined;

  const rawError =
    typeof payload?.error === 'string' ? payload.error : undefined;

  const message =
    typeof payload?.error_description === 'string'
      ? payload.error_description
      : `Unable to load an access token (${response.status}).`;

  return { status: response.status, rawError, message };
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return undefined;
  }
}

function normalizeScopes(scopes: string | Array<string> | undefined) {
  return Array.isArray(scopes) ? scopes.join(' ') : scopes;
}

function abortErrorFromSignal(signal: AbortSignal): unknown {
  if (signal.reason !== undefined) {
    return signal.reason;
  }
  const error = new Error('The operation was aborted.');
  error.name = 'AbortError';
  return error;
}

/**
 * How long new callers join an in-flight token request. Nothing aborts these
 * requests, so without a limit one that stalls would block every retry.
 */
const SHARED_REQUEST_MAX_AGE_MS = 30_000;

/**
 * Drops the signal, so nothing aborts a request that may rotate the session's
 * refresh token. The browser would discard the cookie holding the new one.
 */
function detachRequest(
  request: RequestInit | undefined,
): RequestInit | undefined {
  if (!request?.signal) return request;
  const { signal: _signal, ...detached } = request;
  return detached;
}

/** Rejects once `signal` aborts, leaving `request` itself to finish. */
function rejectOnAbort<T>(
  request: Promise<T>,
  signal: AbortSignal | null | undefined,
): Promise<T> {
  if (!signal) return request;

  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortErrorFromSignal(signal));
    const settle = () => signal.removeEventListener('abort', onAbort);
    signal.addEventListener('abort', onAbort, { once: true });
    request.then(resolve, reject).finally(settle);
    if (signal.aborted) onAbort();
  });
}
