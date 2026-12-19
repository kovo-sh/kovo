/**
 * c60-4dbb02aa5b static kernel guard (< 5s, pure source scan): "was this control refused / did this act not land" is
 * decided once, by the canonical refusal module (`src/server/kernel/support/canonical-refusal.ts`, with
 * `anon-replay-refusal.ts` layering the anonymous-arm identity on top). No kernel oracle or support module outside it
 * may branch directly on the legacy `isDeniedOrNotFoundFact` reading or on a raw `semanticOutcome` denied / not-found
 * comparison, except the shrink-only per-file residue below (pre-existing sites awaiting migration, and readback
 * "object is gone" readings that are not refusal decisions). A count may only go down; lower it here when it does.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KERNEL_DIRS = ['src/server/kernel/oracles', 'src/server/kernel/support']
/** The canonical refusal module and the legacy predicate's own definition. */
const EXEMPT = new Set([
  'src/server/kernel/support/canonical-refusal.ts',
  'src/server/kernel/support/tenancy-visibility-helpers.ts',
])
const LEGACY_CALL = /\bisDeniedOrNotFoundFact\s*\(/g
const RAW_OUTCOME =
  /\bsemanticOutcome\s*[!=]==?\s*['"](?:denied|not_found)['"]|['"](?:denied|not_found)['"]\s*[!=]==?\s*[\w.?]*\bsemanticOutcome\b/g

/** Shrink-only residue (`file -> legacy calls + raw comparisons`). Never add a file or raise a count. */
const RESIDUE: Readonly<Record<string, number>> = {
  'src/server/kernel/oracles/boundary-witness.ts': 3,
  'src/server/kernel/oracles/family-2.ts': 1,
  'src/server/kernel/oracles/field-scope-rls.ts': 1,
  'src/server/kernel/oracles/intra-tenant-rbac-premises.ts': 1,
  // Delete-readback absence (`after` reads not-found on a structured code), not a refusal decision.
  'src/server/kernel/oracles/intra-tenant-rbac.ts': 1,
  'src/server/kernel/oracles/tenancy-canary.ts': 1,
  // `victimCanaryDeleted` readback absence, not a refusal decision.
  'src/server/kernel/oracles/tenancy-context-swap.ts': 1,
  'src/server/kernel/oracles/tenancy-derived-copy.ts': 3,
  'src/server/kernel/oracles/tenancy-handle-squat.ts': 2,
  'src/server/kernel/oracles/tenancy-handle-veto.ts': 5,
  'src/server/kernel/oracles/tenancy-peer-unauth.ts': 2,
  // Provenance `refused` port (already GraphQL-partial guarded); migration tracked separately.
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts': 1,
  'src/server/kernel/oracles/tenancy-visibility-wire-control.ts': 4,
  'src/server/kernel/oracles/tenancy-visibility.ts': 2,
}

/** The four oracle sites c60-4dbb02aa5b routed through the canonical predicate, and the call each must keep. */
const ROUTED: Readonly<Record<string, RegExp>> = {
  'src/server/kernel/oracles/intra-tenant-rbac.ts': /\bisAnonReplayRefused\(anonArmOf\(/,
  // pmr-554a9fe98d60: the canonical call stays, conjoined with the wire / structured-code basis (C70-W1A).
  'src/server/kernel/oracles/auth-state-machine.ts':
    /\bconst isDenied = \(ex: FactExchange\): boolean => isRefusedExchange\(ex\) && wireOrCode\(ex\)/,
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts': /!isRefusedExchange\(f\)/,
  'src/server/kernel/oracles/tenancy-context-swap.ts': /\bisAnonReplayRefused\(anonArmOf\(/,
}

const walk = (dir: string): string[] =>
  readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap(e =>
    e.isDirectory()
      ? walk(join(dir, e.name))
      : e.name.endsWith('.ts')
        ? [relative(ROOT, join(ROOT, dir, e.name))]
        : [],
  )
const count = (src: string): number =>
  (src.match(LEGACY_CALL) ?? []).length + (src.match(RAW_OUTCOME) ?? []).length

test('@kernel c60 guard: no kernel module outside the canonical refusal module reads refusal ad hoc', () => {
  const grew: string[] = []
  const shrank: string[] = []
  const seen = new Set<string>()
  for (const file of KERNEL_DIRS.flatMap(walk).sort()) {
    if (EXEMPT.has(file)) continue
    const n = count(readFileSync(join(ROOT, file), 'utf8'))
    const allowed = RESIDUE[file] ?? 0
    if (n > 0 || allowed > 0) seen.add(file)
    if (n > allowed)
      grew.push(`${file}: ${n} > ${allowed} (route through support/canonical-refusal.ts)`)
    else if (n < allowed) shrank.push(`${file}: ${n} < ${allowed} (lower RESIDUE)`)
  }
  const missing = Object.keys(RESIDUE).filter(f => !seen.has(f))
  assert.deepEqual(grew, [], `ad-hoc refusal readings grew:\n${grew.join('\n')}`)
  assert.deepEqual(shrank, [], `residue shrank; ratchet RESIDUE down:\n${shrank.join('\n')}`)
  assert.deepEqual(missing, [], `RESIDUE names files with no residue:\n${missing.join('\n')}`)
})

test('@kernel c60 guard: the four routed oracle sites keep the canonical call', () => {
  for (const [file, re] of Object.entries(ROUTED))
    assert.match(readFileSync(join(ROOT, file), 'utf8'), re, file)
})

test('@kernel c60 guard: the canonical refusal reading is defined exactly once', () => {
  const defs = KERNEL_DIRS.flatMap(walk).filter(f =>
    /\bexport (?:function|const) (?:exchangeRefusal|isRefusedExchange)\b/.test(
      readFileSync(join(ROOT, f), 'utf8'),
    ),
  )
  assert.deepEqual(defs, ['src/server/kernel/support/canonical-refusal.ts'])
})
