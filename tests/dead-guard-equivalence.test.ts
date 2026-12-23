/**
 * W2A-2 dead-guard equivalence pins (`@kernel`): each guard deleted from `kernel/receipts/composite-*` was either
 * unreachable (its conjunct partner already decides the same inputs) or replaced by the typed role ladder, so the
 * deletion cannot widen any confirm verdict (strict 0.0% FP).
 *
 *  1. `isScopeQueryKey` (TENANT_SCOPE_KEY_RE | SCOPE_KEY_B_RE | SCOPE_KEY_C_RE) sat in an `&&` with the anchored
 *     `EPHEMERAL_HANDLE_KEY_RE`, whose language is finite; no word of that language is a scope key, so the conjunct
 *     never changed the result.
 *  2. The victim-setup cap-name regex in `verifyAttackerProvenance` only ran when `cap === victimSetup.boundCap`, and
 *     `findVictimSetupCandidate` already skips every candidate whose `boundCap` matches the same credential regex.
 *  3. `/^(?:owner|admin)$/i` over a trimmed role token == `canonicalRole(token)` in {owner, admin}.
 *  4. Mode B (`one_shot_transcript`) binds only RFC 9110 409/410; 400/422 consumed-state body prose never qualifies.
 *  5. `AUTH_LOGIC_CLS_RES` (token regexes over the terminal class) only ran under an `auth_or_logic` terminal contract,
 *     whose label domain is the closed registered taxonomy; there the typed `isAuthBoundaryTerminalLabel` (spec /
 *     per-label boundary) decides every label identically.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { canonicalRole } from '../src/server/core/auth/declared-role-rank.ts'
import { isGlobalRoleOrLabel } from '../src/server/kernel/receipts/composite-receipt-3.ts'
import { EPHEMERAL_HANDLE_KEY_RE } from '../src/server/kernel/receipts/composite-terminal-2.ts'
import { TENANT_SCOPE_KEY_RE } from '../src/server/v8-oracle-hydrate.ts'
import {
  DEFAULT_ORACLE_SPEC_REGISTRY,
  buildTerminalClassContractMap,
  isAuthBoundaryTerminalLabel,
  resolveCompositeTerminalContract,
} from '../src/server/oracle-spec.ts'
import { normalizeTerminalVulnClass } from '../src/server/kernel/oracles/family-3.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const src = (rel: string) => readFileSync(join(repoRoot, rel), 'utf8')

// Verbatim copies of the deleted predicates (reference semantics for the equivalence pins only).
const DELETED_SCOPE_KEY_B_RE =
  /user|member|principal|role|perm|scope|acl|project|namespace|env|admin|priv|subject|actor|grant|entitlement/i
const DELETED_SCOPE_KEY_C_RE =
  /file|path|resource|entity|object|record|doc|target|bucket|repo|folder/i
const deletedIsScopeQueryKey = (k: string): boolean =>
  TENANT_SCOPE_KEY_RE.test(k) || DELETED_SCOPE_KEY_B_RE.test(k) || DELETED_SCOPE_KEY_C_RE.test(k)
const DELETED_CREDENTIAL_CAP_RE =
  /(?:token|secret|key|auth|session|jwt|bearer|cookie|cred|pass|login|sign)/i
const DELETED_OWNER_ADMIN_RE = /^(?:owner|admin)$/i
const DELETED_AUTH_LOGIC_CLS_RES: readonly RegExp[] = [
  /(?:^|_)(?:auth|authentication|jwt|oauth|sso|token|session|stale|privilege)(?:_|$)/i,
  /(?:^|_)(?:unauthori[sz]ed|unapproved|maker_checker|mfa|login|password|credential)(?:_|$)/i,
]
const deletedIsAuthLogicCls = (cls: string): boolean =>
  DELETED_AUTH_LOGIC_CLS_RES.some(r => r.test(cls))

/** The full (finite) language of the anchored ephemeral-handle key regex, read from its own source. */
function ephemeralKeyLanguage(): string[] {
  const m = /^\^\(\?:([a-z|]+)\)\(\?:ids\?\)\?\$$/.exec(EPHEMERAL_HANDLE_KEY_RE.source)
  assert.ok(m, `EPHEMERAL_HANDLE_KEY_RE shape changed: ${EPHEMERAL_HANDLE_KEY_RE.source}`)
  assert.equal(
    EPHEMERAL_HANDLE_KEY_RE.flags,
    '',
    'EPHEMERAL_HANDLE_KEY_RE must stay case-sensitive',
  )
  return m[1]!.split('|').flatMap(w => [w, `${w}id`, `${w}ids`])
}

test('isScopeQueryKey was dead: the ephemeral-handle key language is disjoint from every scope-key regex', () => {
  const lang = ephemeralKeyLanguage()
  assert.ok(lang.length > 0)
  for (const k of lang) {
    assert.ok(EPHEMERAL_HANDLE_KEY_RE.test(k), k)
    assert.equal(
      deletedIsScopeQueryKey(k),
      false,
      `ephemeral key "${k}" is a scope key; the deleted guard was live`,
    )
  }
  // Keys the deleted guard rejected are still rejected by the surviving ephemeral conjunct.
  for (const k of [
    'userid',
    'tenantid',
    'orgid',
    'projectid',
    'fileid',
    'resourceid',
    'ownerid',
    'path',
    'repo',
  ])
    assert.equal(EPHEMERAL_HANDLE_KEY_RE.test(k), false, k)
  assert.doesNotMatch(
    src('src/server/kernel/receipts/composite-terminal-2.ts'),
    /isScopeQueryKey|SCOPE_KEY_[BC]_RE/,
  )
  assert.doesNotMatch(src('src/server/kernel/receipts/composite-terminal-3.ts'), /isScopeQueryKey/)
})

test('victim-setup cap-name regex was dead: findVictimSetupCandidate already drops credential-named boundCaps', () => {
  const vs = src('src/server/kernel/invariants/victim-setup-idor.ts')
  const decl = /const CREDENTIAL_CAP_RE =\s*(\/[^\n]+\/[a-z]*)\n/.exec(vs)
  assert.ok(decl, 'CREDENTIAL_CAP_RE declaration moved')
  assert.equal(
    decl[1],
    String(DELETED_CREDENTIAL_CAP_RE),
    'upstream skip must cover exactly the deleted regex',
  )
  assert.match(
    vs,
    /if \(boundCap\) \{\s*if \(\s*helpers\.isLoginCap\(boundCap\) \|\|\s*CREDENTIAL_CAP_RE\.test\(boundCap\) \|\|/,
  )
  assert.doesNotMatch(
    src('src/server/kernel/receipts/composite-receipt-4.ts'),
    /token\|secret\|key\|auth\|session/,
  )
})

test('canonicalRole owner/admin == deleted /^(?:owner|admin)$/i on trimmed role tokens', () => {
  const corpus = [
    'owner',
    'admin',
    'OWNER',
    'Admin',
    'aDmIn',
    'owners',
    'superadmin',
    'admins',
    'editor',
    'member',
    'viewer',
    'platform_admin',
    'org_admin',
    'owner@org-a',
    'admin:org-a',
    '',
    'own',
    'adm',
    'ADMİN',
    'ownerr',
    'admin\n',
    'adm\u0131n',
    'owne\u0280',
    '\u212Aadmin',
    'root',
    'admin1',
  ]
  for (const raw of corpus) {
    const p = raw.trim()
    const c = canonicalRole(p)
    assert.equal(
      c === 'owner' || c === 'admin',
      DELETED_OWNER_ADMIN_RE.test(p),
      JSON.stringify(raw),
    )
  }
  // Case-variant role labels keep one verdict through the scoped single-part carve-out.
  for (const [a, b] of [
    ['owner', 'OWNER'],
    ['admin', 'Admin'],
    ['admin', 'admin '],
  ] as const)
    for (const scoped of [true, false])
      assert.equal(
        isGlobalRoleOrLabel(a, null, scoped),
        isGlobalRoleOrLabel(b, null, scoped),
        `${a}/${b}/${scoped}`,
      )
  assert.equal(isGlobalRoleOrLabel('owner', null, true), false)
  assert.equal(isGlobalRoleOrLabel('admin', 'org-a', true), false)
  assert.equal(isGlobalRoleOrLabel('superadmin', null, true), true)
})

test('Mode B consumed-state body regexes are gone: only RFC 9110 409/410 binds a Mode-A failure', () => {
  const r1 = src('src/server/kernel/receipts/composite-receipt-1.ts')
  const r5 = src('src/server/kernel/receipts/composite-receipt-5.ts')
  assert.doesNotMatch(r1, /CONSUMED_STATE_RES/)
  assert.doesNotMatch(r5, /CONSUMED_STATE_RES/)
  assert.match(r5, /if \(st !== 409 && st !== 410\)/)
})

/** Every class that reaches the economic-terminal conjunct: its composite contract is `auth_or_logic` on some OOB arm. */
function authOrLogicDomain(): string[] {
  const labels = new Set<string>([
    ...Object.keys(buildTerminalClassContractMap()),
    'webhook_forgery',
  ])
  for (const spec of DEFAULT_ORACLE_SPEC_REGISTRY.list()) for (const l of spec.labels) labels.add(l)
  return [...labels]
    .map(normalizeTerminalVulnClass)
    .filter(
      cls =>
        resolveCompositeTerminalContract(cls, false) === 'auth_or_logic' ||
        resolveCompositeTerminalContract(cls, true) === 'auth_or_logic',
    )
}

test('AUTH_LOGIC_CLS_RES == typed isAuthBoundaryTerminalLabel over the whole auth_or_logic label domain', () => {
  const domain = authOrLogicDomain()
  for (const cls of [
    'missing_authentication',
    'authentication_bypass',
    'maker_checker_bypass',
    'double_spend',
    'webhook_forgery',
  ])
    assert.ok(domain.includes(cls), cls)
  for (const cls of domain) {
    assert.equal(isAuthBoundaryTerminalLabel(cls), deletedIsAuthLogicCls(cls), cls)
    // The composite gate normalizes once; casing / separator variants of a mapped label decide identically.
    for (const variant of [cls.toUpperCase(), cls.replace(/_/g, '-')])
      assert.equal(
        isAuthBoundaryTerminalLabel(normalizeTerminalVulnClass(variant)),
        deletedIsAuthLogicCls(cls),
        variant,
      )
  }
  // The FP-critical auth labels stay auth-boundary (never decided by the economic conservation oracle alone).
  for (const cls of [
    'authentication_bypass',
    'auth_bypass',
    'missing_authentication',
    'maker_checker_bypass',
    'stale_privilege_use',
  ])
    assert.equal(isAuthBoundaryTerminalLabel(cls), true, cls)
  for (const cls of [
    'business_logic',
    'double_spend',
    'race_condition',
    'ledger_overcredit',
    'webhook_forgery',
    'unregistered_label',
  ])
    assert.equal(isAuthBoundaryTerminalLabel(cls), false, cls)
  assert.doesNotMatch(
    src('src/server/kernel/receipts/composite-receipt-1.ts'),
    /AUTH_LOGIC_CLS_RES/,
  )
  assert.doesNotMatch(
    src('src/server/kernel/receipts/composite-receipt-6.ts'),
    /AUTH_LOGIC_CLS_RES/,
  )
})
