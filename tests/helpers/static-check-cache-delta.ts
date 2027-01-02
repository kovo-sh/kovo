import { fileCacheStats } from '../../scripts/lib/static-check-file-cache.mts'

/** Runs one in-process static check and counts the files its findings cache served (`hits`) and scanned (`misses`). */
export async function cacheDelta<T>(
  run: () => T | Promise<T>,
): Promise<{ readonly result: T; readonly hits: number; readonly misses: number }> {
  const before = fileCacheStats()
  const result = await run()
  const after = fileCacheStats()
  return { result, hits: after.hits - before.hits, misses: after.misses - before.misses }
}
