/** Type surface for `kovo-dispatch-merge-lock.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare const MERGE_LOCK_NAME: string
export declare const MERGE_LOCK_TIMEOUT_MS: number
export declare function withMergeLock<T>(
  lockDir: string,
  fn: () => T | Promise<T>,
  deps?: { readonly onWait?: () => void },
): Promise<T>
export declare function withMergeLockReleased<T>(
  lockDir: string,
  fn: () => Promise<T>,
  deps?: object,
): Promise<T>
