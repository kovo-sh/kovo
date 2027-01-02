/**
 * C19 W0 verification-lead contract: closed reject lattice (AST totality over every kernel oracle reject literal),
 * counterfactual premise substitution against the UNCHANGED kernel, and the `VerificationLead` brand (never a Finding).
 * The pre-close wire selector's admission predicates are pinned in `tests/verification-lead-wire-selector.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import {
  inspectReexportShimSource,
  liveShimSplits,
  loadLiveShimPooling,
  loadRepoMoveLedger,
} from '../scripts/lib/path-aliases.ts'
import type { Finding } from '../src/domain.ts'
import { mintVerificationLead, type LeadRejectClass, type VerificationLead } from '../src/lead.ts'
import type { ObjectBindingRejectCode } from '../src/server/kernel/support/object-reject-codes.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLES_DIR = join(REPO_ROOT, 'src/server/kernel/oracles')
/** Kernel support modules (shared reject helpers / reason tables the oracles call into): scanned with the oracles. */
const SUPPORT_DIR = join(REPO_ROOT, 'src/server/kernel/support')

// ------------------------------------------------------------------------------------------------
// AST totality
// ------------------------------------------------------------------------------------------------

/** Local reject-helper callees across the oracles -> index of the reject-code argument. */
const REJECT_CALLEES: Readonly<Record<string, number>> = {
  fail: 0,
  rej: 0,
  reject: 0,
  no: 0,
  bad: 0,
  mit: 0,
  r: 0,
  verdict: 0,
  mk: 1,
  rejectModernSaasVerdict: 1,
}
const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/

/**
 * Reject-helper names whose EVERY same-file declaration is annotated `: never`: a throw helper carries an internal
 * control-flow tag (e.g. a response decoder's `undecodable` / `truncated` projection), never a verdict code.
 */
function neverReturningCallees(sf: ts.SourceFile): Set<string> {
  const decls = new Map<string, boolean[]>()
  const visit = (n: ts.Node): void => {
    const fn =
      ts.isFunctionDeclaration(n) && n.name
        ? { name: n.name.text, node: n }
        : ts.isVariableDeclaration(n) &&
            ts.isIdentifier(n.name) &&
            n.initializer &&
            (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
          ? { name: n.name.text, node: n.initializer }
          : null
    if (fn && Object.hasOwn(REJECT_CALLEES, fn.name))
      decls.set(fn.name, [
        ...(decls.get(fn.name) ?? []),
        fn.node.type?.kind === ts.SyntaxKind.NeverKeyword,
      ])
    ts.forEachChild(n, visit)
  }
  visit(sf)
  // Fail closed on shadowing: a name is skipped only when every same-file declaration of it is `never`.
  return new Set([...decls].filter(([, never]) => never.every(Boolean)).map(([name]) => name))
}

/**
 * Reject-code literals of one source: reject-helper call arguments (never a `: never` throw helper's tag) + snake_case
 * keys of reason-description tables (code -> prose). A table whose values are themselves code-shaped (obligation ->
 * code, gap reason -> kind, oracle -> family) is an enum map whose keys are domain vocabulary, not reject codes.
 */
function rejectLiteralsOf(
  file: string,
  text: string,
  out: Map<string, string>,
): Map<string, string> {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const throwHelpers = neverReturningCallees(sf)
  const visit = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      Object.hasOwn(REJECT_CALLEES, n.expression.text) &&
      !throwHelpers.has(n.expression.text)
    ) {
      const arg = n.arguments[REJECT_CALLEES[n.expression.text]!]
      if (arg && ts.isStringLiteralLike(arg) && CODE_RE.test(arg.text) && arg.text !== 'confirmed')
        out.set(arg.text, file)
    }
    if (
      ts.isPropertyAssignment(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text.includes('_') &&
      CODE_RE.test(n.name.text) &&
      ts.isStringLiteralLike(n.initializer) &&
      !CODE_RE.test(n.initializer.text)
    )
      out.set(n.name.text, file)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const tsFilesOf = (dir: string): string[] => readdirSync(dir).filter(f => f.endsWith('.ts'))

/**
 * Every reject-code literal across the kernel oracles (keyed by file basename) and `src/server/kernel/support/` (keyed
 * `kernel/support/<basename>`, so a support module never shadows an oracle's live-shim inheritance).
 */
function kernelOracleRejectLiterals(): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>()
  for (const file of tsFilesOf(ORACLES_DIR))
    out.set(file, rejectLiteralsOf(file, readFileSync(join(ORACLES_DIR, file), 'utf8'), new Map()))
  for (const file of tsFilesOf(SUPPORT_DIR)) {
    const key = `kernel/support/${file}`
    out.set(key, rejectLiteralsOf(key, readFileSync(join(SUPPORT_DIR, file), 'utf8'), new Map()))
  }
  return out
}

const git = (...args: string[]) =>
  spawnSync('git', ['-C', REPO_ROOT, ...args], { encoding: 'utf8' })

/** `from`'s newest committed source that is not yet the pure re-export shim (the verbatim monolith), or null. */
function preShimMonolith(from: string): string | null {
  const parents = git('log', '--format=%H^', '--', from).stdout.split('\n').filter(Boolean)
  for (const rev of ['HEAD', ...parents]) {
    const shown = git('show', `${rev}:${from}`)
    if (shown.status !== 0) return null
    if (!inspectReexportShimSource(shown.stdout, from).ok) return shown.stdout
  }
  return null
}

/**
 * Verbatim-moved literals: `basename -> codes` for every validated `liveShimUntil` split target under the oracles dir
 * whose `from` lies outside it. Only codes already present in `from`'s pre-shim monolith are inherited, so a brand-new
 * code in a split target (or in any non-split oracle) still fails the totality check.
 */
function liveShimMovedOracleLiterals(): Map<string, Set<string>> {
  const pooling = loadLiveShimPooling(REPO_ROOT)
  const out = new Map<string, Set<string>>()
  const oraclesRel = 'src/server/kernel/oracles/'
  for (const [from, targets] of liveShimSplits(loadRepoMoveLedger(REPO_ROOT))) {
    if (from.startsWith(oraclesRel) || !pooling.canonicalOf.has(from)) continue
    const monolith = preShimMonolith(from)
    if (monolith === null) continue
    const codes = new Set(rejectLiteralsOf(from, monolith, new Map()).keys())
    for (const t of targets)
      if (t.startsWith(oraclesRel) && !t.slice(oraclesRel.length).includes('/'))
        out.set(t.slice(oraclesRel.length), codes)
  }
  return out
}

test('lattice is total over every kernel oracle reject literal; unknown codes fail safe to inconclusive', () => {
  const perFile = kernelOracleRejectLiterals()
  const supportFiles = tsFilesOf(SUPPORT_DIR).map(f => `kernel/support/${f}`)
  assert.ok(
    supportFiles.length > 0 && supportFiles.every(f => perFile.has(f)),
    'kernel/support is scanned',
  )
  const codes = new Set([...perFile.values()].flatMap(m => [...m.keys()]))
  assert.ok(codes.size > 300, `extractor found only ${codes.size} literals`)
  const moved = liveShimMovedOracleLiterals()
  const unclassified = [...perFile].flatMap(([file, m]) =>
    [...m.keys()]
      .filter(code => !isClassifiedRejectCode(code) && !moved.get(file)?.has(code))
      .map(code => `${file}:${code}`),
  )
  assert.deepEqual(
    unclassified,
    [],
    'classify every new kernel reject code in reject-lattice.ts / refuted-reject-codes.ts',
  )
  for (const code of [
    'definitely_not_a_kernel_code',
    '',
    '   ',
    'constructor',
    '__proto__',
    'toString',
  ]) {
    // bh-proof-9499a8723-12: an unregistered code is never judged, so it is never a refutation (a hard drop that cannot
    // poison the escrow); `'refuted'` needs an explicit refuted-table entry.
    assert.equal(classifyKernelRejectCode(code), 'inconclusive', JSON.stringify(code))
  }
  assert.equal(classifyKernelRejectCode(42 as unknown as string), 'inconclusive')
  assert.equal(classifyKernelRejectCode('public_operation_veto'), 'refuted')
  assert.equal(classifyKernelRejectCode('preflight_anything'), 'glue')
  assert.equal(classifyKernelRejectCode('missing_role_restriction_premise'), 'premise_gap')
  assert.equal(classifyKernelRejectCode('missing_privileged_control'), 'flash_suppliable')
  assert.equal(classifyKernelRejectCode('graph_integrity'), 'integrity')
  assert.equal(classifyKernelRejectCode('body_destructive_mutation'), 'safety_blocked_destructive')
})

/**
 * OBJ-BIND W0-D: every k2 object-binding graph refusal has an explicit, typed lattice disposition (a new graph code fails
 * `tsc` here and in `reject-codes/tenancy.ts`); none falls through to the unregistered-code default.
 */
const OBJECT_BINDING_DISPOSITION = {
  owner_is_probe_principal: 'refuted',
  shared_container_entitled: 'refuted',
  probe_target_object_mismatch: 'refuted',
  victim_anchor_public_or_shared: 'refuted',
  canary_absent_from_probe_data: 'refuted',
  baseline_id_invalid: 'refuted',
  baseline_object_in_attacker_collection: 'refuted',
  victim_object_binding_missing: 'unseedable_custody',
  victim_anchor_unverified: 'unseedable_custody',
  intervening_share_or_grant: 'structural_block',
  missing_same_operation_denied_control: 'flash_suppliable',
  negative_control_missing_or_csrf: 'flash_suppliable',
  unattested_seed_lacks_non_entitlement: 'inconclusive',
  tenant_relation_undecidable: 'inconclusive',
} as const satisfies Record<ObjectBindingRejectCode, LeadRejectClass>

test('every object-binding graph refusal is a registered, typed lattice disposition', () => {
  for (const [code, cls] of Object.entries(OBJECT_BINDING_DISPOSITION)) {
    assert.ok(isClassifiedRejectCode(code), code)
    assert.equal(classifyKernelRejectCode(code), cls, code)
  }
})

test('victim_anchor_public_or_shared is refuted unless a same-object anon 401/403 witness is bound', () => {
  assert.equal(classifyKernelRejectCode('victim_anchor_public_or_shared'), 'refuted')
  const classUnder = (anonDeniedOnSameObject: boolean) =>
    classifyKernelRejectCode('victim_anchor_public_or_shared', {
      kind: 'sealed_capsule',
      oracle: 'tenancy_canary',
      anonDeniedOnSameObject,
      bodyless204WriteNoReadback: false,
      policyPremiseVerified: false,
      anonymousWriteEffect: false,
      crossPrincipalStoredExecution: false,
    })
  assert.equal(classUnder(false), 'refuted')
  assert.equal(classUnder(true), 'unseedable_custody')
})

test('a stored-execution refusal is a structural block only beside a sealed cross-principal execution', () => {
  const classUnder = (code: string, crossPrincipalStoredExecution: boolean) =>
    classifyKernelRejectCode(code, {
      kind: 'sealed_capsule',
      oracle: 'browser_exec',
      anonDeniedOnSameObject: false,
      bodyless204WriteNoReadback: false,
      policyPremiseVerified: false,
      anonymousWriteEffect: false,
      crossPrincipalStoredExecution,
    })
  for (const [code, alone] of [
    ['clean_twin_not_same_page', 'inconclusive'],
    ['xss_stored_privileged_writer', 'refuted'],
    ['xss_stored_writer_undeclared', 'flash_suppliable'],
  ] as const) {
    assert.equal(classifyKernelRejectCode(code), alone, code)
    assert.equal(classUnder(code, false), alone, code)
    assert.equal(classUnder(code, true), 'structural_block', code)
  }
  const fired = 'clean_twin_load_carries_payload'
  assert.equal(classUnder(fired, true), classUnder(fired, false), 'no other twin defect is lifted')
})

// ------------------------------------------------------------------------------------------------
// Fixtures: member-rotates-owner-only-key access-control attempt (parity TP with its premise removed)
// ------------------------------------------------------------------------------------------------

// ------------------------------------------------------------------------------------------------
// Lead brand + premise-citation classes
// ------------------------------------------------------------------------------------------------

test('a VerificationLead is never assignable to a Finding and carries no severity / replay spec / tier', () => {
  const lead: VerificationLead = mintVerificationLead({
    admitClass: 'premise_gap',
    origin: 'http://127.0.0.1:4410',
    operationKey: 'POST /api/orgs/:id/api-keys/rotate',
    family: 'intra_tenant_rbac',
    oracle: 'intra_tenant_rbac',
    reasonCode: 'missing_role_restriction_premise',
    probeExchangeId: 'prb',
    witnesses: [{ kind: 'wire_probe_2xx', exchangeIds: ['prb'] }],
    kisSnapshotId: 'kis-1',
    alternateWitnesses: [],
    missingFact: null,
  })
  // @ts-expect-error a lead is not a Finding
  const asFinding: Finding = lead
  void asFinding
  for (const k of ['severity', 'replaySpecId', 'verificationTier', 'title', 'status'])
    assert.equal(k in lead, false, k)
  assert.ok(Object.isFrozen(lead))
  assert.equal(lead.disposition, 'open')
})

test('premise citation errors are premise_gap (admissible class); a security-claim refutation is refuted', () => {
  for (const code of [
    'invalid_whitebox_guard_premise',
    'invalid_schema_role_premise',
    'invalid_role_defining_mutation_premise',
    'unknown_premise_kind',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'premise_gap', code)
  }
  assert.equal(classifyKernelRejectCode('probe_not_ok'), 'inconclusive')
  for (const code of [
    'probe_empty_data',
    'canary_absent_from_probe_data',
    'actor_role_not_below_required',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'refuted', code)
  }
})
