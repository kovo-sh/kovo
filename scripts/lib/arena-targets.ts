/**
 * Arena target set + per-target white-box repo map (`scripts/arena-race.ts`).
 *
 *   --apps a,b --twins a-clean --repo-dirs a=/farm/repos/a,b=/farm/repos/b,a-clean=/farm/repos/a-clean
 *   --variant-leads a=/leads/a.json,a-clean=/leads/a.json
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
 *
 * `--variant-leads` maps a target to a pre-computed `ghsa-variant-leads.json` its in-process cell projects to
 * `/surface/` (`KOVO_VARIANT_LEADS_PATH`, scoped per cell). It may be partial (an unmapped target is an unassisted
 * cell) but names no unknown target, maps existing files only, and keeps clean-twin symmetry: a twin is mapped iff its
 * paired `--apps` entry is, so an assisted app is never scored against an unassisted clean twin (or vice versa).
 */
import { realpathSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { ArenaUsageError } from './arena-cell-runtime.ts'

export interface ArenaTargetSet {
  readonly apps: readonly string[]
  readonly twins: readonly string[]
  /** `target -> absolute repo dir`; empty = black-box race. */
  readonly repoDirs: Readonly<Record<string, string>>
  /** `target -> absolute ghsa-variant-leads.json`; an unmapped target runs unassisted. */
  readonly variantLeads: Readonly<Record<string, string>>
}

/** `<flag> a=/path,b=/path2` -> `{ a: '/abs/path', b: '/abs/path2' }` (no duplicate keys, no empty side). */
function parseTargetPathMap(flag: string, noun: string, raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const pair of raw.split(',').map(s => s.trim())) {
    if (pair === '') continue
    const eq = pair.indexOf('=')
    if (eq <= 0 || eq === pair.length - 1)
      throw new ArenaUsageError(`${flag} entry '${pair}' must be <target>=<${noun}>`)
    const target = pair.slice(0, eq)
    if (Object.hasOwn(out, target)) throw new ArenaUsageError(`${flag} maps '${target}' twice`)
    out[target] = resolve(pair.slice(eq + 1))
  }
  return out
}

/** `--repo-dirs a=/path,a-clean=/path2` -> `{ a: '/abs/path', 'a-clean': '/abs/path2' }`. */
export const parseRepoDirs = (raw: string): Record<string, string> =>
  parseTargetPathMap('--repo-dirs', 'dir', raw)

/** `--variant-leads a=/l.json,a-clean=/l.json` -> `{ a: '/abs/l.json', 'a-clean': '/abs/l.json' }`. */
export const parseVariantLeads = (raw: string): Record<string, string> =>
  parseTargetPathMap('--variant-leads', 'ghsa-variant-leads.json', raw)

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

function validateVariantLeads(set: ArenaTargetSet): void {
  const { apps, twins, variantLeads } = set
  const targets = [...apps, ...twins]
  const unknown = Object.keys(variantLeads).filter(t => !targets.includes(t))
  if (unknown.length > 0)
    throw new ArenaUsageError(`--variant-leads names unknown target(s): ${unknown.join(', ')}`)
  for (const [target, file] of Object.entries(variantLeads)) {
    let isFile: boolean
    try {
      isFile = statSync(file).isFile()
    } catch {
      throw new ArenaUsageError(`--variant-leads ${target}=${file} does not exist`)
    }
    if (!isFile) throw new ArenaUsageError(`--variant-leads ${target}=${file} is not a file`)
  }
  if (apps.length === 0) return // twin-only race: no in-process app/twin pairing to keep symmetric
  twins.forEach((twin, i) => {
    const app = apps[i]!
    if (Object.hasOwn(variantLeads, app) === Object.hasOwn(variantLeads, twin)) return
    throw new ArenaUsageError(
      `--variant-leads must map clean twin '${twin}' and its paired app '${app}' together (or neither)`,
    )
  })
}

/** Validate the race's target set, repo map and leads map (see module doc); throws `ArenaUsageError` on violation. */
export function validateArenaTargets(set: ArenaTargetSet): void {
  validateTargetSet(set)
  validateVariantLeads(set)
}

function validateTargetSet(set: ArenaTargetSet): void {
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

/** The target's `ghsa-variant-leads.json`, or null for an unassisted cell. */
export function targetVariantLeads(
  set: Pick<ArenaTargetSet, 'variantLeads'>,
  target: string,
): string | null {
  return set.variantLeads[target] ?? null
}

/** `kovo-bench` argv of a `default` cell, forwarding the cell's white-box repo (`--repo <dir>`) when mapped. */
export function withBenchRepo(benchCmd: readonly string[], repoDir: string | null): string[] {
  return repoDir === null ? [...benchCmd] : [...benchCmd, '--repo', repoDir]
}
