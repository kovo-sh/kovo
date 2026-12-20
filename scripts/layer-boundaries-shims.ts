/**
 * Ledger-recorded pure re-export shim detection and validated `liveShimUntil` split exemptions for
 * `scripts/check-layer-boundaries.ts` (moved verbatim; see that file's header for the policy).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { liveShimSplits, resolveSplitTargets, validateLedgerEntries } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import {
  extractResolvedImports,
  reexportShimSpecifiers,
  resolveSpecifier,
} from './lib/ts-imports.ts'
import type { ResolverConfig } from './lib/ts-imports.ts'
import { FILE_CYCLE_BASELINE } from './lib/file-scc.ts'
import type { Violation, ViolationKind } from './check-layer-boundaries.ts'

export type ScanImports = (file: string) => ReturnType<typeof extractResolvedImports>

export interface ShimInfo {
  /** Resolved re-export targets that are ledger-recorded destinations of this shim. */
  readonly targets: readonly string[]
}

export function detectShims(
  files: readonly string[],
  texts: ReadonlyMap<string, string>,
  ledger: PathMoveLedger,
  config: ResolverConfig,
): Map<string, ShimInfo> {
  const shims = new Map<string, ShimInfo>()
  if (ledger.moves.length === 0) return shims
  for (const file of files) {
    const destinations = new Set(resolveSplitTargets(file, ledger).filter(t => t !== file))
    for (const m of ledger.moves) if (m.from === file) destinations.add(m.to)
    if (destinations.size === 0) continue
    const specs = reexportShimSpecifiers(texts.get(file)!, file)
    if (!specs) continue
    const targets = specs
      .map(s => resolveSpecifier(s, file, config).resolved)
      .filter((t): t is string => t !== null && destinations.has(t))
    if (targets.length > 0) shims.set(file, { targets })
  }
  return shims
}

/** Follow an import target through ledger-tracked pure shims (bounded depth). */
export function followShims(target: string, shims: ReadonlyMap<string, ShimInfo>): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  const stack = [target]
  while (stack.length > 0) {
    const t = stack.pop()!
    if (seen.has(t)) continue
    seen.add(t)
    const shim = shims.get(t)
    if (shim && seen.size < 64) stack.push(...shim.targets)
    else out.push(t)
  }
  return out
}

export type SplitGroups = ReadonlyMap<string, ReadonlySet<string>>

/** `from -> targets` of live-shim splits whose `from` is a detected pure shim AND whose entries validate on disk. */
export function liveSplitGroups(
  rootDir: string,
  ledger: PathMoveLedger,
  shims: ReadonlyMap<string, ShimInfo>,
): SplitGroups {
  const groups = new Map<string, ReadonlySet<string>>()
  for (const [from, targets] of liveShimSplits(ledger)) {
    const own = { version: 1 as const, moves: ledger.moves.filter(m => m.from === from) }
    if (shims.has(from) && validateLedgerEntries(rootDir, own).ok)
      groups.set(from, new Set(targets))
  }
  return groups
}

export type SplitAllowances = ReadonlyMap<string, readonly string[]> // `<kind>|<file>` -> baselined `<edgeKind>:<to>` allowances

/** Baselined `upward-sublayer-import` / `peer-oracle-import` allowances per kind + file in the file-gate baseline. */
export function splitAllowances(rootDir: string): SplitAllowances {
  const path = join(rootDir, FILE_CYCLE_BASELINE)
  if (!existsSync(path)) return new Map()
  const raw = JSON.parse(readFileSync(path, 'utf8')) as {
    exceptions?: Record<string, Record<string, string[]>>
  }
  const kinds = ['upward-sublayer-import', 'peer-oracle-import'] as const
  return new Map(
    kinds.flatMap(k =>
      Object.entries(raw.exceptions?.[k] ?? {}).map(([f, a]) => [`${k}|${f}`, a] as const),
    ),
  )
}

/**
 * Drop sublayer findings that are a validated split's own conserved mass; returns the exempt count per split `from`.
 * The import target is the finding's import edge at that line (detail suffix `from '<to>'`); unmatched stays a violation.
 * A target's upward / peer-oracle import is conserved only when `from` already holds that allowance (same violation kind
 * and edge kind; both import targets compared through their own split group), so a split never admits an edge `from` lacked.
 */
export function applySplitExemptions(
  violations: Violation[],
  groups: SplitGroups,
  importsOf: ScanImports,
  allowances: SplitAllowances,
): Map<string, number> {
  const exempt = new Map<string, number>()
  if (groups.size === 0) return exempt
  const ownerOf = (file: string) =>
    [...groups].find(([, targets]) => targets.has(file))?.[0] ?? null
  const canon = (file: string) => (groups.has(file) ? file : (ownerOf(file) ?? file))
  // A `value` allowance also covers a `typeOnly` edge to the same target (weaker); never the reverse.
  const kinds = (edgeKind: string) => (edgeKind === 'typeOnly' ? ['typeOnly', 'value'] : [edgeKind])
  const inherited = (kind: ViolationKind, owner: string, edgeKind: string, to: string) =>
    (allowances.get(`${kind}|${owner}`) ?? []).some(a =>
      kinds(edgeKind).some(
        k => a.startsWith(`${k}:`) && canon(a.slice(k.length + 1)) === canon(to),
      ),
    )
  const groupOf = (
    kind: ViolationKind,
    from: string,
    to: string,
    edgeKind: string,
  ): string | null => {
    if (kind !== 'upward-sublayer-import' && kind !== 'peer-oracle-import') return null
    if (groups.has(from)) return groups.get(from)!.has(to) ? from : null // pure shim forwarding edge
    const owner = ownerOf(from)
    if (owner === null) return null
    if (kind === 'peer-oracle-import' && groups.get(owner)!.has(to)) return owner // sibling targets of one split
    return inherited(kind, owner, edgeKind, to) ? owner : null
  }
  const kept = violations.filter(v => {
    const edge =
      v.file &&
      importsOf(v.file).find(e => e.line === v.line && v.detail.endsWith(`from '${e.resolved}'`))
    const group = edge && edge.resolved ? groupOf(v.kind, v.file!, edge.resolved, edge.kind) : null
    if (group !== null) exempt.set(group, (exempt.get(group) ?? 0) + 1)
    return group === null
  })
  violations.splice(0, violations.length, ...kept)
  return exempt
}
