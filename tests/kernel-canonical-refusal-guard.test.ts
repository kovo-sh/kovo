/**
 * c60-4dbb02aa5b static kernel guard (< 5s, pure source scan): "was this control refused / did this act not land" is
 * decided once, by the canonical refusal module (`src/server/kernel/support/canonical-refusal.ts`, with
 * `anon-replay-refusal.ts` layering the anonymous-arm identity on top). No kernel oracle or support module outside it
 * may branch directly on the legacy `isDeniedOrNotFoundFact` reading, the wire-only `isHttpDeniedOrNotFound` fold, a raw
 * `semanticOutcome` denied / not-found comparison, or a custom status-derived denial helper (a `*DeniedStatus` /
 * `*DeniedCode` declaration, the retired `authDeniedStatus`, or a synthesized `? 401 :` / `? 403 :` denial status),
 * except the shrink-only per-file residue below (pre-existing sites awaiting migration, and readback "object is gone"
 * readings that are not refusal decisions). A count may only go down; lower it here when it does.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KERNEL_DIRS = [
  'src/server/kernel/oracles',
  'src/server/kernel/support',
  'src/server/kernel/causal',
]
/** The canonical refusal module and the legacy predicate's own definition. */
const EXEMPT = new Set([
  'src/server/kernel/support/canonical-refusal.ts',
  'src/server/kernel/support/tenancy-visibility-helpers.ts',
])
const LEGACY_CALL = /\b(?:isDeniedOrNotFoundFact|isHttpDeniedOrNotFound)\s*\(/g
const RAW_OUTCOME =
  /\bsemanticOutcome\s*[!=]==?\s*['"](?:denied|not_found)['"]|['"](?:denied|not_found)['"]\s*[!=]==?\s*[\w.?]*\bsemanticOutcome\b/g

/** A custom status-derived denial helper (fix-systemic-2xx-denial-guard-v2: `family-2`'s retired `authDeniedStatus`). */
const DENIAL_HELPER =
  /\bauthDeniedStatus\b|\b(?:function|const|let|var)\s+\w*[Dd]enied(?:Status|Code)\b|\?\s*40[13]\s*:/g

/** Shrink-only residue (`file -> legacy calls + raw comparisons`). Never add a file or raise a count. */
const RESIDUE: Readonly<Record<string, number>> = {
  // `wireOrCode`: an evidence-basis conjunct on the canonical `isRefusedExchange`, never a refusal decision alone.
  'src/server/kernel/oracles/auth-state-machine.ts': 1,
  'src/server/kernel/oracles/boundary-witness.ts': 2,
  // Wire-only `isHttpDeniedOrNotFound` control fold (narrower than the canonical reading; migration tracked separately).
  'src/server/kernel/oracles/family-4.ts': 1,
  'src/server/kernel/oracles/field-scope-rls.ts': 1,
  'src/server/kernel/causal/rbac-dynamic-premise-eval.ts': 1,
  // Delete-readback absence (`after` reads not-found on a structured code), not a refusal decision.
  'src/server/kernel/oracles/intra-tenant-rbac-settlement.ts': 1,
  // WRU Gap 1: the CWE-306 unauth arm, moved verbatim out of the tenancy-peer-unauth.ts live shim.
  'src/server/kernel/oracles/missing-authentication-unauth-read.ts': 2,
  'src/server/kernel/oracles/temporal-revocation.ts': 1,
  // C95-S4: `unauthControl`'s named-tenant denial pool, moved verbatim out of the tenancy-canary.ts live shim.
  'src/server/kernel/oracles/tenancy-canary-settlement.ts': 1,
  // `victimCanaryDeleted` readback absence, not a refusal decision.
  'src/server/kernel/oracles/tenancy-context-swap.ts': 1,
  // Wire-only `isHttpDeniedOrNotFound` swap / anon ports (narrower than the canonical reading).
  'src/server/kernel/oracles/tenancy-created-id.ts': 3,
  'src/server/kernel/oracles/tenancy-derived-copy.ts': 2,
  'src/server/kernel/oracles/tenancy-handle-veto.ts': 5,
  // Provenance `refused` port (already GraphQL-partial guarded); migration tracked separately.
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts': 1,
  'src/server/kernel/oracles/tenancy-visibility-wire-control.ts': 2,
  'src/server/kernel/oracles/tenancy-visibility.ts': 2,
  // Hydration demotion of wire-denied steps (no credit), not an oracle refusal decision.
  'src/server/kernel/support/hydrate-6.ts': 1,
  'src/server/kernel/support/hydrate-7.ts': 1,
  // PGI-W0-4: the two DRV002 liveness / baseline-denial sites moved verbatim out of tenancy-visibility-wire-control.ts.
  'src/server/kernel/support/tenancy-visibility-defaults.ts': 2,
}

/** The oracle sites c60-4dbb02aa5b (and fix-systemic-2xx-denial-guard-v2) routed through the canonical predicate, and the call each must keep. */
const ROUTED: Readonly<Record<string, RegExp>> = {
  'src/server/kernel/oracles/intra-tenant-rbac-controls.ts': /\bisAnonReplayRefused\(anonArmOf\(/,
  // pmr-554a9fe98d60: the canonical call stays, conjoined with the wire / structured-code basis (C70-W1A).
  'src/server/kernel/oracles/auth-state-machine.ts':
    /\bconst isDenied = \(ex: FactExchange\): boolean => isRefusedExchange\(ex\) && wireOrCode\(ex\)/,
  'src/server/kernel/oracles/tenancy-prior-grant-scope.ts': /!isRefusedExchange\(f\)/,
  'src/server/kernel/oracles/tenancy-context-swap.ts': /\bisAnonReplayRefused\(anonArmOf\(/,
  // A same-actor login / IdP bounce never credits a denied control (`untyped_denial`). `family-2` sits in the kernel
  // file SCC, so it reads the canonical login-bounce leaf rather than importing `canonical-refusal.ts` (which would grow
  // the shrink-only SCC baseline).
  'src/server/kernel/oracles/family-2.ts':
    /\{ authDenied: isAuthDenied\(f\), bounce: isLoginBounce\(f\) \}/,
  'src/server/kernel/oracles/tenancy-handle-squat.ts': /\bconst refused = isAttestedRefusal\(df\)/,
  // c60-01c1ec334f: a login / IdP bounce never credits a named control or the direct O_b read refusal.
  'src/server/kernel/oracles/boundary-witness.ts':
    /\bisRefusedControl: typeof exactReplayRefusal400 = \(x, f, pf, v\) =>\s+\(isAnonExchange\(x\) \? isRefusedExchange\(f\) : isAttestedRefusal\(f\)\) \|\|/,
  'src/server/kernel/oracles/tenancy-derived-copy.ts':
    /\(isAnonExchange\(x\) \? isRefusedExchange\(fact\(x\)\) : isAttestedRefusal\(fact\(x\)\)\) && !carries\(x\)/,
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
  [LEGACY_CALL, RAW_OUTCOME, DENIAL_HELPER].reduce((n, re) => n + (src.match(re) ?? []).length, 0)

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

test('@kernel c60 guard: a planted ad-hoc refusal reading inside an oracle fails the guard', () => {
  const planted = [
    'if (isDeniedOrNotFoundFact(f)) return null',
    'const refused = isHttpDeniedOrNotFound(f.status)',
    "if (f.semanticOutcome === 'denied') return 401",
    "const gone = 'not_found' === f.semanticOutcome",
    'export function authDeniedStatus(c: HRec): number | null {',
    'const controlDeniedStatus = (c: HRec) => c.status',
    'return f && isRedirect(s) ? 401 : null',
  ]
  for (const line of planted) assert.equal(count(`const x = 1\n${line}\n`), 1, line)
  // Planted into the two migrated oracles' live source, each lifts the file above its (zero) residue.
  for (const file of ['family-2.ts', 'tenancy-handle-squat.ts'].map(
    f => `src/server/kernel/oracles/${f}`,
  )) {
    const src = readFileSync(join(ROOT, file), 'utf8')
    assert.equal(count(src), RESIDUE[file] ?? 0, file)
    for (const line of planted)
      assert.ok(count(`${src}\n${line}\n`) > (RESIDUE[file] ?? 0), `${file}: ${line}`)
  }
  // Negative controls: the canonical call and unrelated status reads stay clean.
  for (const line of [
    "if (exchangeRefusal(f) !== 'auth_denied') return null",
    'const refused = isAttestedRefusal(df)',
    "if (f.semanticOutcome === 'ok') return null",
    'const isDenied = isHttpAuthDenied(s)',
  ])
    assert.equal(count(line), 0, line)
})

test('@kernel c60 guard: the routed oracle sites keep the canonical call', () => {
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
  // The login / IdP bounce leaf both the canonical module and file-SCC oracles (`family-2`) read.
  const bounce = KERNEL_DIRS.flatMap(walk).filter(f =>
    /\bexport (?:function|const) isLoginBounce\b/.test(readFileSync(join(ROOT, f), 'utf8')),
  )
  assert.deepEqual(bounce, ['src/server/kernel/support/login-bounce.ts'])
  assert.match(
    readFileSync(join(ROOT, 'src/server/kernel/support/canonical-refusal.ts'), 'utf8'),
    /if \(isLoginBounce\(f\)\) return 'untyped_denial'/,
  )
})
