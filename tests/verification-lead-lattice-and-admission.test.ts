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
import {
  createKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import type { ObjectBindingRejectCode } from '../src/server/kernel/support/object-binding-types.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { applyCounterfactualEdits } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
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
  // The object-binding legs (`kernel/support/object-binding-*.ts`): `rejected(code, detail)` and the PRG arms' `refuse`.
  rejected: 0,
  refuse: 0,
}
const CODE_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/

/**
 * Leg-tag callees: the argument is a member of a kernel-internal refusal union that never surfaces as a verdict reason
 * code (it rides only in a veto `detail` or a `===` branch; pinned by the `PrgRefusal` test below). The members are
 * read off the union's own declaration, so a literal outside the union still fails totality as an unclassified code.
 */
const LEG_TAG_UNIONS: Readonly<Record<string, { readonly file: string; readonly alias: string }>> =
  {
    refuse: { file: 'object-binding-prg-arms.ts', alias: 'PrgRefusal' },
  }

/** The string-literal members of type alias `alias` declared in `kernel/support/<file>` (empty: not found). */
function unionMembersOf(file: string, alias: string): Set<string> {
  const sf = ts.createSourceFile(
    file,
    readFileSync(join(SUPPORT_DIR, file), 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const decl = sf.statements.find(
    (st): st is ts.TypeAliasDeclaration => ts.isTypeAliasDeclaration(st) && st.name.text === alias,
  )
  const members = decl && ts.isUnionTypeNode(decl.type) ? decl.type.types : []
  return new Set(
    members.flatMap(m =>
      ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? [m.literal.text] : [],
    ),
  )
}

const LEG_TAGS: ReadonlyMap<string, Set<string>> = new Map(
  Object.entries(LEG_TAG_UNIONS).map(([callee, u]) => [callee, unionMembersOf(u.file, u.alias)]),
)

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
      const legTag =
        arg !== undefined &&
        ts.isStringLiteralLike(arg) &&
        LEG_TAGS.get(n.expression.text)?.has(arg.text) === true
      if (
        arg &&
        ts.isStringLiteralLike(arg) &&
        CODE_RE.test(arg.text) &&
        arg.text !== 'confirmed' &&
        !legTag
      )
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

/**
 * OB sign-off gap 5: the totality scan reads the object-binding emitters. Every `kernel/support/object-binding-*.ts`
 * `rejected(code, ..)` literal is scanned (non-vacuous) and is an `ObjectBindingRejectCode` with a typed disposition;
 * every PRG-leg `refuse(tag)` literal is a `PrgRefusal` member, and a `PrgRefusal` reaches the verdict only as the
 * `prg_unbound` veto's `detail` text or a `===` branch, never as a reason code.
 */
test('object-binding emitters are in the totality scan; PRG refusals stay leg tags, never reason codes', () => {
  const perFile = kernelOracleRejectLiterals()
  const obFiles = tsFilesOf(SUPPORT_DIR).filter(f => f.startsWith('object-binding-'))
  const sourceOf = (f: string): ts.SourceFile =>
    ts.createSourceFile(f, readFileSync(join(SUPPORT_DIR, f), 'utf8'), ts.ScriptTarget.Latest, true)
  const callArgsOf = (sf: ts.SourceFile, callee: string): ts.Expression[] => {
    const out: ts.Expression[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === callee)
        out.push(n.arguments[0]!)
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return out
  }
  let rejectedSites = 0
  for (const f of obFiles) {
    const scanned = perFile.get(`kernel/support/${f}`)!
    // A computed code (`rejected(code, ..)`) is an `ObjectBindingRejectCode`: the `satisfies` table above covers it.
    for (const arg of callArgsOf(sourceOf(f), 'rejected')) {
      if (!ts.isStringLiteralLike(arg)) continue
      rejectedSites++
      assert.ok(scanned.has(arg.text), `${f}: rejected('${arg.text}') is scanned`)
      assert.ok(
        Object.hasOwn(OBJECT_BINDING_DISPOSITION, arg.text),
        `${f}: ${arg.text} has a typed disposition`,
      )
    }
  }
  assert.ok(rejectedSites > 0, 'the scan reads object-binding rejected(..) sites')

  const tags = LEG_TAGS.get('refuse')!
  assert.ok(tags.size > 0, 'PrgRefusal members are read off its declaration')
  let refuseSites = 0
  for (const f of obFiles)
    for (const arg of callArgsOf(sourceOf(f), 'refuse')) {
      if (!ts.isStringLiteralLike(arg)) continue // typed `PrgRefusal` (`refuse`'s parameter)
      refuseSites++
      assert.ok(tags.has(arg.text), `${f}: refuse('${arg.text}') is a PrgRefusal`)
      assert.equal(
        perFile.get(`kernel/support/${f}`)!.has(arg.text),
        false,
        `${f}: ${arg.text} is no reject code`,
      )
    }
  assert.ok(refuseSites > 0, 'the scan reads PRG refuse(..) sites')

  // Every `.refusal` read of a `prgObjectLeg` result rides in a template (`detail`) or a `===` branch.
  const consumers = [
    ...tsFilesOf(ORACLES_DIR).map(f => join(ORACLES_DIR, f)),
    ...tsFilesOf(SUPPORT_DIR).map(f => join(SUPPORT_DIR, f)),
  ]
    .filter(path => !path.endsWith('object-binding-prg-legs.ts'))
    .map(path =>
      ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true),
    )
    .filter(sf => callArgsOf(sf, 'prgObjectLeg').length > 0)
  assert.ok(consumers.length > 0, 'prgObjectLeg has kernel consumers')
  for (const sf of consumers) {
    const reads: ts.PropertyAccessExpression[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isPropertyAccessExpression(n) && n.name.text === 'refusal') reads.push(n)
      ts.forEachChild(n, visit)
    }
    visit(sf)
    for (const read of reads) {
      const parent = read.parent
      const inDetail =
        ts.isTemplateSpan(parent) &&
        ts.isPropertyAssignment(parent.parent.parent) &&
        parent.parent.parent.name.getText(sf) === 'detail'
      const inBranch =
        ts.isBinaryExpression(parent) &&
        parent.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
        ts.isStringLiteralLike(parent.right) &&
        tags.has(parent.right.text)
      assert.ok(
        inDetail || inBranch,
        `${sf.fileName}: ${parent.getText(sf)} keeps PrgRefusal a leg tag`,
      )
    }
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
    })
  assert.equal(classUnder(false), 'refuted')
  assert.equal(classUnder(true), 'unseedable_custody')
})

// ------------------------------------------------------------------------------------------------
// Fixtures: member-rotates-owner-only-key access-control attempt (parity TP with its premise removed)
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4410'
const MARKER = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
/** The role-defining premise an attempt recorded without host verification. */
const UNVERIFIED = {
  kind: 'role_defining_mutation',
  hostVerified: false,
  operationKey: '',
  requiredRole: 'owner',
  effectKind: 'api_key_rotation',
  changedField: 'keys',
} as const
const bindPremise = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 | null =>
  applyCounterfactualEdits(s, ['bindHostRolePremise'])

function kx(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  role: string | null,
  status: number,
  body?: unknown,
): IntraTenantRbacExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    query: {},
    status,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: role,
    requestHeaders: persona ? { 'x-persona': persona } : {},
    // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
    credentialFingerprint: persona ? `fp-${persona}` : null,
    ...(body !== undefined ? { responseBody: JSON.stringify(body), responseJson: body } : {}),
  }
}
function rbacSnapshot(
  opts: { dropPriv?: boolean; premise?: IntraTenantRbacInput['premise'] } = {},
): KernelInputSnapshotV1 {
  const rotate = '/api/orgs/org-a/api-keys/rotate',
    list = '/api/orgs/org-a/api-keys'
  // WRU-K4c: the owner > member order the substituted premise relies on, as a pre-probe wire separating pair.
  const sepHi = kx('sep_hi', 1, 'GET', '/api/orgs/org-a/settings', 'owner_a', 'owner', 200, {
    retentionDays: 30,
  })
  const sepLo = kx('sep_lo', 2, 'GET', '/api/orgs/org-a/settings', 'member_a', 'member', 403, {
    error: 'forbidden',
  })
  const priv = kx('owner_rotate', 3, 'POST', rotate, 'owner_a', 'owner', 200)
  const before = kx('before', 4, 'GET', list, 'owner_a', 'owner', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const probe = {
    ...kx('prb', 5, 'POST', rotate, 'member_a', 'member', 200),
    requestBody: { label: MARKER },
  }
  const denied = kx('denied', 6, 'POST', rotate, null, null, 401)
  const after = kx('after', 7, 'GET', list, 'owner_a', 'owner', 200, {
    keys: [{ id: 'k1', label: MARKER }],
  })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: opts.premise ?? null,
    ...(opts.dropPriv ? {} : { privilegedControlExchange: priv }),
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [sepHi, sepLo, priv, before, denied, after],
  }
  const personas = [
    { handle: 'owner_a', tenantRef: 'tenant-a', role: 'owner' },
    { handle: 'member_a', tenantRef: 'tenant-a', role: 'member' },
  ]
  return captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), { personas })
}

// ------------------------------------------------------------------------------------------------
// Counterfactual premise substitution
// ------------------------------------------------------------------------------------------------

/** The UNCHANGED kernel's non-minting counterfactual replay of a (premise-edited) snapshot. */
const wouldConfirm = (s: KernelInputSnapshotV1): boolean =>
  createKernel().replayCounterfactualPremise(hydrateIntraTenantRbacInput(s)).wouldConfirm

test('premise substitution re-runs the unchanged kernel: confirms only when the premise was the sole gap', () => {
  const snap = rbacSnapshot()
  assert.equal(snap.verdict.confirmed, false)
  assert.equal(snap.verdict.reasonCode, 'missing_role_restriction_premise')
  const edited = bindPremise({ ...snap, policyPremise: UNVERIFIED })
  assert.ok(edited?.policyPremise)
  assert.equal(edited.policyPremise.requiredRole, 'owner')
  assert.equal(wouldConfirm(edited), true)
  assert.equal(bindPremise(snap), null, 'no recorded effect -> no substitution')
  const noPriv = rbacSnapshot({ dropPriv: true })
  assert.equal(wouldConfirm(bindPremise({ ...noPriv, policyPremise: UNVERIFIED })!), false)
  assert.equal(wouldConfirm(snap), false)
})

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
