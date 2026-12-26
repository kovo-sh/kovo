/**
 * Sleep until a named file changes: one in-process watcher for the life of a wait, with the caller's re-check interval
 * behind it.
 *
 * Open it BEFORE the first check. A change that lands during a check is remembered and ends the next `wait` at once, so
 * no wake-up is lost between a check and its sleep. Names are watched through their directory, so a file that is
 * replaced by rename, or does not exist yet, still wakes. A directory that is absent or cannot be watched is reported
 * once and only loses the early wake: the re-check interval still bounds the wait.
 */
import { existsSync, type FSWatcher, watch } from 'node:fs'
import { basename, dirname } from 'node:path'

export type Woke = 'changed' | 'timeout' | 'aborted'

export interface PathWake {
  /** Block until a watched file changed since the last `wait` returned, at worst `ms`. */
  wait(ms: number, signal: AbortSignal | undefined): Promise<Woke>
  close(): void
}

/** The shortest `jittered` re-check, as a share of its interval. */
export const JITTER_FLOOR = 0.75
/** 75-100% of `ms`: many waiters started together drift apart, and none re-checks later than `ms`. */
export const jittered = (ms: number): number =>
  Math.ceil(ms * (JITTER_FLOOR + Math.random() * (1 - JITTER_FLOOR)))

export function openPathWake(
  files: readonly string[],
  onUnwatchable: (dir: string, why: string) => void,
): PathWake {
  let dirty = false
  let wake: (() => void) | null = null
  const watchers: FSWatcher[] = []
  const byDir = new Map<string, Set<string>>()
  for (const f of files)
    byDir.set(dirname(f), (byDir.get(dirname(f)) ?? new Set()).add(basename(f)))
  for (const [dir, names] of byDir) {
    if (!existsSync(dir)) continue
    const failed = (err: unknown) => onUnwatchable(dir, String((err as Error)?.message ?? err))
    try {
      const w = watch(dir, { persistent: false }, (_event, name) => {
        if (name !== null && !names.has(name)) return
        dirty = true
        wake?.()
      })
      w.on('error', failed)
      watchers.push(w)
    } catch (err) {
      failed(err) // e.g. the inotify watch limit
    }
  }
  return {
    wait(ms, signal) {
      return new Promise(settle => {
        const done = (why: Woke) => {
          clearTimeout(timer)
          signal?.removeEventListener('abort', onAbort)
          wake = null
          if (why === 'changed') dirty = false
          settle(why)
        }
        const onAbort = () => done('aborted')
        const timer = setTimeout(() => done('timeout'), ms)
        if (signal?.aborted) return done('aborted')
        if (dirty) return done('changed')
        signal?.addEventListener('abort', onAbort, { once: true })
        wake = () => done('changed')
      })
    },
    close() {
      for (const w of watchers) w.close()
    },
  }
}
