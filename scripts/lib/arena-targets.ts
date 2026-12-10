/**
 * Arena target set + per-target white-box repo map (`scripts/arena-race.ts`).
 *
 *   --apps a,b --twins a-clean --repo-dirs a=/farm/repos/a,b=/farm/repos/b,a-clean=/farm/repos/a-clean
 *
 * Every rule fails closed with `ArenaUsageError` (exit 2) before any cell runs:
 *   - at least one target; no duplicates; `apps ∩ twins = ∅` (a target is scored as exactly one role);
 *   - twin-app pairing: with both lists given, `--twins[i]` is the clean twin of `--apps[i]`, so twins never
 *     outnumber apps (a twin-only race is allowed: a cluster runner races each twin in its own process);
 *   - the repo map is empty (black-box race) or complete (every target maps to an existing directory) and names no
 *     unknown target, so white-box and black-box cells never mix within one race;
 *   - a clean twin's repo realpath never equals an app's realpath (a twin reading the vulnerable checkout is not a
 *     clean twin); symlinked aliases are compared after `realpathSync`.
 * The `default` engine arm forwards its cell's repo to `kovo-bench --repo` (never silently black-box).
 */
import { realpathSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { ArenaUsageError } from './arena-cell-runtime.ts'

export interface ArenaTargetSet {
  readonly apps: readonly string[]
  readonly twins: readonly string[]
  /** `target -> absolute repo dir`; empty = black-box race. */
  readonly repoDirs: Readonly<Record<string, string>>
}

/** `--repo-dirs a=/path,a-clean=/path2` -> `{ a: '/abs/path', 'a-clean': '/abs/path2' }` (no duplicate keys). */
export function parseRepoDirs(raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const pair of raw.split(',').map(s => s.trim())) {
    if (pair === '') continue
    const eq = pair.indexOf('=')
    if (eq <= 0 || eq === pair.length - 1)
      throw new ArenaUsageError(`--repo-dirs entry '${pair}' must be <target>=<dir>`)
    const target = pair.slice(0, eq)
    if (Object.hasOwn(out, target)) throw new ArenaUsageError(`--repo-dirs maps '${target}' twice`)
    out[target] = resolve(pair.slice(eq + 1))
  }
  return out
}

function realDir(target: string, dir: string): string {
  let real: string
  try {
    real = realpathSync(dir)
  } catch {
    throw new ArenaUsageError(`--repo-dirs ${target}=${dir} does not exist`)
  }
  if (!statSync(real).isDirectory())
    throw new ArenaUsageError(`--repo-dirs ${target}=${dir} is not a directory`)
  return real
}

function assertUnique(flag: string, list: readonly string[]): void {
  const seen = new Set<string>()
  for (const t of list) {
    if (seen.has(t)) throw new ArenaUsageError(`duplicate ${flag} entry '${t}'`)
    seen.add(t)
  }
}

/** Validate the race's target set and repo map (see module doc); throws `ArenaUsageError` on any violation. */
export function validateArenaTargets(set: ArenaTargetSet): void {
  const { apps, twins, repoDirs } = set
  if (apps.length + twins.length === 0) throw new ArenaUsageError('--apps (or --twins) is required')
  assertUnique('--apps', apps)
  assertUnique('--twins', twins)
  const appSet = new Set(apps)
  const both = twins.filter(t => appSet.has(t))
  if (both.length > 0)
    throw new ArenaUsageError(
      `--apps and --twins overlap (${both.join(', ')}): a target has one role`,
    )
  if (apps.length > 0 && twins.length > apps.length)
    throw new ArenaUsageError(
      `--twins pairs each twin with the --apps entry at its index: ${twins.length} twins > ${apps.length} apps`,
    )
  const mapped = Object.keys(repoDirs)
  if (mapped.length === 0) return
  const targets = [...apps, ...twins]
  const unknown = mapped.filter(t => !targets.includes(t))
  if (unknown.length > 0)
    throw new ArenaUsageError(`--repo-dirs names unknown target(s): ${unknown.join(', ')}`)
  const missing = targets.filter(t => !Object.hasOwn(repoDirs, t))
  if (missing.length > 0)
    throw new ArenaUsageError(
      `--repo-dirs must map every target or none (missing: ${missing.join(', ')})`,
    )
  const appReal = new Map(apps.map(a => [realDir(a, repoDirs[a]!), a]))
  twins.forEach((twin, i) => {
    const shared = appReal.get(realDir(twin, repoDirs[twin]!))
    if (shared === undefined) return
    const paired = apps[i] === shared ? 'its paired app' : 'app'
    throw new ArenaUsageError(
      `clean twin '${twin}' shares ${paired} '${shared}' repo checkout (twin realpath must differ)`,
    )
  })
}

/** The white-box repo of one target, or null for a black-box race. */
export function targetRepoDir(
  set: Pick<ArenaTargetSet, 'repoDirs'>,
  target: string,
): string | null {
  return set.repoDirs[target] ?? null
}

/** `kovo-bench` argv of a `default` cell, forwarding the cell's white-box repo (`--repo <dir>`) when mapped. */
export function withBenchRepo(benchCmd: readonly string[], repoDir: string | null): string[] {
  return repoDir === null ? [...benchCmd] : [...benchCmd, '--repo', repoDir]
}
