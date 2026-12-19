/** Repo identity and per-repo operation locks (split from `github-repo-sync.ts`). */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'

const repoFullNamePattern = /^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/

const repoLockTails = new Map<string, Promise<void>>()
/** Ref-count of holders currently inside `fn()` per key (stays > 0 until every holder finishes). */
const activeRepoLockHolders = new Map<string, number>()

/** Canonical clone-root identity: symlinked/relative aliases of one root must share a lock key. */
function canonicalLockRoot(targetRootDir: string): string {
  const resolved = resolve(targetRootDir)
  try {
    return realpathSync(resolved)
  } catch (err) {
    // Only a not-yet-created root may fall back to its lexical path; any other failure surfaces.
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return resolved
    throw err
  }
}

function repoLockKey(targetRootDir: string, fullName: string): string {
  return `${canonicalLockRoot(targetRootDir)}::${fullName.toLowerCase()}`
}

export function isRepoOperationLocked(targetRootDir: string, repoSlug: string): boolean {
  const { fullName } = parseRepoFullName(repoSlug)
  return (activeRepoLockHolders.get(repoLockKey(targetRootDir, fullName)) ?? 0) > 0
}

/**
 * Serialize concurrent clone/resync/unlink operations for the same `(cloneRoot, owner/repo)` key.
 * Waiters observe `options.signal` while queued without breaking serialization for subsequent callers.
 */
export async function withRepoOperationLock<T>(
  targetRootDir: string,
  repoSlug: string,
  fn: () => Promise<T> | T,
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  options.signal?.throwIfAborted()
  const { fullName } = parseRepoFullName(repoSlug)
  const key = repoLockKey(targetRootDir, fullName)
  const previous = repoLockTails.get(key)

  let release!: () => void
  const current = new Promise<void>(resolvePromise => {
    release = resolvePromise
  })
  const tail = (previous ?? Promise.resolve()).then(() => current)
  repoLockTails.set(key, tail)

  const waitForTurn = async (): Promise<void> => {
    if (!previous) return
    const signal = options.signal
    if (!signal) {
      await previous
      return
    }
    if (signal.aborted) {
      throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError')
    }
    await new Promise<void>((resolveWait, rejectWait) => {
      const onAbort = () => {
        rejectWait(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
      }
      signal.addEventListener('abort', onAbort, { once: true })
      previous.then(
        () => {
          signal.removeEventListener('abort', onAbort)
          resolveWait()
        },
        () => {
          signal.removeEventListener('abort', onAbort)
          resolveWait()
        },
      )
    })
  }

  let acquired = false
  try {
    await waitForTurn()
    options.signal?.throwIfAborted()
    acquired = true
    activeRepoLockHolders.set(key, (activeRepoLockHolders.get(key) ?? 0) + 1)
    return await fn()
  } finally {
    if (acquired) {
      const remaining = (activeRepoLockHolders.get(key) ?? 1) - 1
      if (remaining > 0) activeRepoLockHolders.set(key, remaining)
      else activeRepoLockHolders.delete(key)
    }
    release()
    // Unlink the tail only once it settles: `tail` resolves after every predecessor has released, so an
    // aborted queued waiter can never drop the chain while an earlier holder is still inside `fn()`.
    void tail.then(() => {
      if (repoLockTails.get(key) === tail) repoLockTails.delete(key)
    })
  }
}

export function parseRepoFullName(rawName: string): {
  fullName: string
  owner: string
  repo: string
} {
  const fullName = rawName.trim()
  if (!repoFullNamePattern.test(fullName) || fullName.includes('..')) {
    throw new Error(`Invalid GitHub repository name: "${fullName}". Expected "owner/repo".`)
  }
  const [owner, repo] = fullName.split('/')
  if (
    !owner ||
    !repo ||
    owner === '.' ||
    owner === '..' ||
    repo === '.' ||
    repo === '..' ||
    owner.startsWith('-') ||
    repo.startsWith('-')
  ) {
    throw new Error(`Invalid GitHub repository name: "${fullName}". Expected "owner/repo".`)
  }
  return { fullName, owner, repo }
}

/**
 * Sync pre-check: `listMountedRepos` never mounts (nor `measureProjectDiskBytes` counts) a dot-leading owner or repo
 * directory, so syncing one would land bytes outside project disk accounting. Reject it before any clone starts.
 */
export function assertMountableRepoName(rawName: string): void {
  const { fullName, owner, repo } = parseRepoFullName(rawName)
  if (owner.startsWith('.') || repo.startsWith('.')) {
    throw new Error(
      `Unsupported GitHub repository name: "${fullName}". Dot-leading owner/repo names cannot be mounted into a project.`,
    )
  }
}
