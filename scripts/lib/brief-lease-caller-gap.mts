/**
 * Caller-neighborhood lease-coverage advisory for deletion / cutover briefs (FIX-NO-COMMITS c).
 *
 * A brief whose `## Deliverable Check` manifest declares `must_not_exist` rules deletes or mutates symbols. Every direct
 * caller of those symbols must change in the same branch; a caller outside the brief's file lease (worst: a hard-fenced
 * kernel / parity file) means the worker stops mid-cutover or bounces at landing. This module computes, at `$0`, the
 * direct callers of each rule from the same per-SHA import graph the Turn-0 neighborhood renders
 * (`repo-symbol-neighborhood.mts`, cached under `~/.cache/kovo/symbol-maps/`) and reports the unleased ones:
 *
 *   - `file`           -> direct importers of the deleted file (or of any file under a deleted directory);
 *   - `member`         -> direct importers of `file` whose AST references the identifier `name`;
 *   - `call_signature` -> direct importers of `file` whose AST references the identifier `container`;
 *   - `call_pattern`   -> files under `glob` with a `callee(...)` call site (the manifest's own AST evaluator).
 *
 * Advisory only: `check-worker-brief.mjs` prints `LEASE_CALLER_GAP_WARNING` lines (exit 1 only under
 * `--strict-callers`); a symbol-map failure is a structured `unavailable` outcome, never a dispatch block.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'
import {
  describeDeliverableRule,
  findCallPatternSites,
  type MustNotExistRule,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import { isKernelFencedPath } from './dispatch-lease-overrun.mts'
import { loadOrBuildSymbolMap, type RepoSymbolMap } from './repo-symbol-neighborhood.mts'

export const LEASE_CALLER_GAP_WARNING = 'LEASE_CALLER_GAP_WARNING'

export type LeaseCallerGap = {
  /** `describeDeliverableRule` of the `must_not_exist` rule. */
  readonly rule: string
  /** Direct callers outside the lease, sorted. */
  readonly unleased: readonly string[]
  /** The subset of `unleased` inside the hard kernel / parity fence. */
  readonly fenced: readonly string[]
}

export type LeaseCallerGapScan =
  | { readonly kind: 'skipped'; readonly reason: 'no_deletion_rules' | 'empty_lease' }
  | { readonly kind: 'unavailable'; readonly message: string }
  | { readonly kind: 'scanned'; readonly gaps: readonly LeaseCallerGap[] }

export type LeaseCallerGapInput = {
  readonly briefText: string
  /** The brief's leased paths / globs. */
  readonly lease: readonly string[]
  /** Lease membership (`fileInLease` of kovo-dispatch-greening.mjs over `lease`). */
  readonly inLease: (file: string) => boolean
  readonly repoRoot: string
  /** Per-SHA symbol-map cache directory (`defaultSymbolMapCacheDir()` in production). */
  readonly cacheDir: string
}

/** Reverse adjacency: `importers[i]` = indices of files that import `files[i]` directly. */
function reverseImports(map: RepoSymbolMap): number[][] {
  const importers: number[][] = map.files.map(() => [])
  map.imports.forEach((targets, from) => {
    for (const to of targets) importers[to]!.push(from)
  })
  return importers
}

/** True when the worktree source of `file` contains an Identifier `name` (AST walk; comments / strings never match). */
function referencesIdentifier(repoRoot: string, file: string, name: string): boolean {
  let text: string
  try {
    text = readFileSync(join(repoRoot, file), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false // deleted in the worktree: nothing to edit
    throw err
  }
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false)
  const visit = (node: ts.Node): boolean =>
    (ts.isIdentifier(node) && node.text === name) || (ts.forEachChild(node, visit) ?? false)
  return visit(sf)
}

/** Direct caller files of one `must_not_exist` rule (sorted, deduplicated, the deleted targets excluded). */
async function directCallers(
  rule: MustNotExistRule,
  map: RepoSymbolMap,
  importers: readonly (readonly number[])[],
  repoRoot: string,
): Promise<string[]> {
  if (rule.kind === 'call_pattern') {
    const sites = (await findCallPatternSites(rule, repoRoot)) ?? []
    return [...new Set(sites.map(site => site.file))].sort()
  }
  const anchor = rule.kind === 'file' ? rule.path : rule.file
  const inTarget = (f: string) =>
    f === anchor || (rule.kind === 'file' && f.startsWith(`${anchor}/`))
  const targets = map.files.flatMap((f, i) => (inTarget(f) ? [i] : []))
  const callers = new Set(targets.flatMap(i => importers[i]!.map(from => map.files[from]!)))
  const name =
    rule.kind === 'member' ? rule.name : rule.kind === 'call_signature' ? rule.container : null
  return [...callers]
    .filter(f => !inTarget(f) && (name === null || referencesIdentifier(repoRoot, f, name)))
    .sort()
}

/** Unleased direct callers of every `must_not_exist` rule in the brief's `## Deliverable Check` manifest. */
export async function scanLeaseCallerGaps(input: LeaseCallerGapInput): Promise<LeaseCallerGapScan> {
  const parsed = parseDeliverableCheck(input.briefText)
  const rules = parsed.kind === 'present' ? parsed.manifest.must_not_exist : []
  if (rules.length === 0) return { kind: 'skipped', reason: 'no_deletion_rules' }
  if (input.lease.length === 0) return { kind: 'skipped', reason: 'empty_lease' }
  let map: RepoSymbolMap
  try {
    map = loadOrBuildSymbolMap({ repoDir: input.repoRoot, cacheDir: input.cacheDir }).map
  } catch (err) {
    return { kind: 'unavailable', message: err instanceof Error ? err.message : String(err) }
  }
  const importers = reverseImports(map)
  const gaps: LeaseCallerGap[] = []
  for (const rule of rules) {
    const callers = await directCallers(rule, map, importers, input.repoRoot)
    const unleased = callers.filter(f => !input.inLease(f))
    if (unleased.length === 0) continue
    gaps.push({
      rule: describeDeliverableRule(rule),
      unleased,
      fenced: unleased.filter(isKernelFencedPath),
    })
  }
  return { kind: 'scanned', gaps }
}

/** One advisory line per gap: `LEASE_CALLER_GAP_WARNING <rule>: N unleased direct caller(s): ... [hard-fenced: ...]`. */
export function formatLeaseCallerGap(gap: LeaseCallerGap): string {
  const fenced = gap.fenced.length
    ? ` hard-fenced (kernel/parity, needs an explicit lease): ${gap.fenced.join(', ')}`
    : ''
  return (
    `${LEASE_CALLER_GAP_WARNING} ${gap.rule}: ${gap.unleased.length} unleased direct caller(s): ` +
    `${gap.unleased.join(', ')}${fenced}`
  )
}
