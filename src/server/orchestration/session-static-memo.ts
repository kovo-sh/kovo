/**
 * Caller-scoped, content-keyed memo of the session static white-box pass (`buildSessionStaticSurface`). A benchmark
 * harness that opens many runs over the SAME immutable checkout (each run on its own fresh copy) opens one
 * `withSessionStaticMemo` scope around them; inside it each distinct (repo content, analysis options) pair is analysed
 * at most once. Outside any scope every call analyses afresh (`off`: product runs are unchanged).
 *
 * Key (fail closed: any doubt is a `bypass`, never a stale hit):
 *   - repo content: one sorted walk of EVERY entry under the repo root (tracked, untracked, ignored and `.git` alike):
 *     relative path + kind + exec bit + SHA-256 of the bytes (symlinks: the link text). A fresh copy invalidates git's
 *     stat cache, so `git status` would re-read every tracked byte anyway and never hashes ignored files; the full walk
 *     is the one path. Any other file type (socket, FIFO, device) or unreadable entry bypasses the memo;
 *   - analysis options: the caller's options value (runtime Server Actions, the runtime env the budgets resolve from).
 * Analyzer code needs no digest: the memo lives in one process's heap, whose loaded analyzer modules cannot change.
 *
 * Reuse: only a result the caller marks `reusable` (every stage ok, no deadline / grammar-fault residue) is stored,
 * and only when it is path-independent (no string embeds the analysed root, so another copy's root yields the same
 * value) and survives `structuredClone` deep-strictly equal (lossless, prototypes included). The first caller keeps
 * the value it computed; the memo holds a private clone and hands every hit its own clone (no caller can mutate
 * another caller's view). The pass is synchronous, so no two calls are ever in flight together.
 *
 * Lifetime: the table belongs to the outermost scope (`AsyncLocalStorage`: concurrent scopes never share entries) and
 * is cleared when that scope settles.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'

type MemoTable = Map<string, unknown>
const scope = new AsyncLocalStorage<MemoTable>()

/** Run `run` with one static-pass memo (re-entrant: a nested call joins the open scope); cleared when it settles. */
export async function withSessionStaticMemo<T>(run: () => Promise<T>): Promise<T> {
  if (scope.getStore()) return run()
  const table: MemoTable = new Map()
  try {
    return await scope.run(table, run)
  } finally {
    table.clear()
  }
}

export type StaticMemoOutcome =
  | { readonly kind: 'off' }
  | { readonly kind: 'hit' }
  | { readonly kind: 'miss'; readonly stored: boolean; readonly reason: string | null }
  | { readonly kind: 'bypass'; readonly reason: string }

export interface StaticMemoRequest<T> {
  readonly repoDir: string
  /** Every input besides the repo bytes that can change the analysis (must be JSON-serializable). */
  readonly options: unknown
  /** False when the live run's deadline / abort already overtook the pass (the gated stages must degrade afresh). */
  readonly live: boolean
  readonly compute: () => T
  /** Whether a computed value is a complete, deterministic function of the key (never a deadline-shaped partial). */
  readonly reusable: (value: T) => boolean
}

/** `compute()` through the open scope's memo (see the module doc for the key and reuse rules). */
export function memoizedStaticPass<T>(req: StaticMemoRequest<T>): {
  readonly value: T
  readonly outcome: StaticMemoOutcome
} {
  const table = scope.getStore()
  if (!table) return { value: req.compute(), outcome: { kind: 'off' } }
  if (!req.live)
    return { value: req.compute(), outcome: { kind: 'bypass', reason: 'run_not_live' } }
  const digest = repoContentDigest(req.repoDir)
  if (digest.kind === 'bypass')
    return { value: req.compute(), outcome: { kind: 'bypass', reason: digest.reason } }
  const key = createHash('sha256')
    .update(digest.value)
    .update('\0')
    .update(JSON.stringify(req.options))
    .digest('hex')
  if (table.has(key))
    return { value: structuredClone(table.get(key)) as T, outcome: { kind: 'hit' } }
  const value = req.compute()
  const refusal = storeRefusal(req, value)
  if (refusal === null) table.set(key, structuredClone(value))
  return { value, outcome: { kind: 'miss', stored: refusal === null, reason: refusal } }
}

/** Why `value` must not be stored, else `null`. */
function storeRefusal<T>(req: StaticMemoRequest<T>, value: T): string | null {
  if (!req.reusable(value)) return 'not_reusable'
  const roots = new Set([req.repoDir, realpathSync(req.repoDir)])
  if (embedsAny(value, roots, new Set())) return 'path_dependent'
  let clone: unknown
  try {
    clone = structuredClone(value)
  } catch (err) {
    return `not_cloneable:${err instanceof Error ? err.name : 'unknown'}`
  }
  return isDeepStrictEqual(clone, value) ? null : 'lossy_clone'
}

/** Whether any string reachable from `value` contains one of `roots` (Map / Set / array / plain object walk). */
function embedsAny(value: unknown, roots: ReadonlySet<string>, seen: Set<object>): boolean {
  if (typeof value === 'string') {
    for (const r of roots) if (value.includes(r)) return true
    return false
  }
  if (typeof value !== 'object' || value === null || seen.has(value)) return false
  seen.add(value)
  const children: Iterable<unknown> =
    value instanceof Map
      ? [...value.keys(), ...value.values()]
      : value instanceof Set || Array.isArray(value)
        ? value
        : [...Object.keys(value), ...Object.values(value)]
  for (const c of children) if (embedsAny(c, roots, seen)) return true
  return false
}

type RepoDigest =
  | { readonly kind: 'digest'; readonly value: string }
  | { readonly kind: 'bypass'; readonly reason: string }

/** SHA-256 over every entry under `root` (sorted walk; see the module doc), or the reason it cannot be pinned. */
function repoContentDigest(root: string): RepoDigest {
  const hash = createHash('sha256')
  const walk = (abs: string, rel: string): string | null => {
    for (const name of readdirSync(abs).sort()) {
      const childAbs = join(abs, name)
      const childRel = rel === '' ? name : `${rel}/${name}`
      const st = lstatSync(childAbs)
      if (st.isDirectory()) {
        hash.update(`d\0${childRel}\0`)
        const reason = walk(childAbs, childRel)
        if (reason !== null) return reason
      } else if (st.isSymbolicLink()) {
        hash.update(`l\0${childRel}\0${readlinkSync(childAbs)}\0`)
      } else if (st.isFile()) {
        const fileHash = createHash('sha256').update(readFileSync(childAbs)).digest('hex')
        hash.update(`f\0${childRel}\0${(st.mode & 0o111) !== 0 ? 'x' : '-'}\0${fileHash}\0`)
      } else {
        return 'special_file'
      }
    }
    return null
  }
  try {
    const reason = walk(root, '')
    return reason === null
      ? { kind: 'digest', value: hash.digest('hex') }
      : { kind: 'bypass', reason }
  } catch (err) {
    const code =
      (err as NodeJS.ErrnoException).code ?? (err instanceof Error ? err.name : 'unknown')
    return { kind: 'bypass', reason: `unreadable:${code}` }
  }
}
