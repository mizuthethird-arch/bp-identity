import { AsyncLocalStorage } from 'node:async_hooks';

/** What an audit row takes from the request it was written in. */
export interface RequestScope {
  requestId: string | null;
  ipHash: Buffer | null;
}

const storage = new AsyncLocalStorage<RequestScope>();

/** Runs fn with the request's id and hashed IP visible to every audit write inside it. */
export function runInRequestScope<T>(scope: RequestScope, fn: () => T): T {
  return storage.run(scope, fn);
}

/** The request scope of the current call chain, or empty values outside a request. */
export function currentRequestScope(): RequestScope {
  return storage.getStore() ?? { requestId: null, ipHash: null };
}
