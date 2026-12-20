/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the prove host's sibling role-guard auto-premise: a mounted repo whose
 * policy model attests an UNGUARDED admin route against verified same-file guarded siblings (`sibling_handler_premise`)
 * binds the AST-verified sibling guard as the route's `target` white-box premise, judged by the UNTOUCHED
 * `intra_tenant_rbac` kernel:
 *   - vulnerable twin (unguarded `POST /api/admin/settings` beside `requireAdmin` siblings; member 403 / admin 200 on
 *     the guarded sibling) -> CONFIRMED;
 *   - clean twin 1 (the route carries the guard: member 403 on the target) -> REJECTED by the kernel (`probe_not_ok`);
 *   - clean twin 2 (no guarded sibling anywhere: members legitimately allowed) -> REJECTED
 *     (`missing_role_restriction_premise` + `auto_guard_anchor_unresolved=`), never an invented premise;
 *   - variants: a vacuous sibling guard (no deny exit) binds nothing; a denying sibling guard imported from another
 *     repo file resolves through host TS module resolution and CONFIRMS like its same-file twin.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { NO_SMALL_DOMAIN_K6, NO_WIRE_AUTH_CUSTODY } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARK = 'kovo_rb_5c0e7d2a9b41f863e7a05d1c4b92f6e3'
const SETTINGS = '/api/admin/settings'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]

type Twin = 'vuln' | 'guarded' | 'open' | 'vacuous' | 'cross_file'

/** Express admin router: named handlers, a same-file `requireAdmin` middleware (vacuous: no deny exit). */
function adminRepo(t: TestContext, twin: Twin): string {
  const root = mkdtempSync(join(tmpdir(), 'rbac-sib-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/routes'), { recursive: true })
  const deny =
    twin === 'vacuous'
      ? `  if (req.user.role !== 'admin') console.log('not admin')`
      : `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`
  const guard = twin === 'open' ? '' : 'requireAdmin, '
  const guardDef = [`function requireAdmin(req, res, next) {`, deny, `  next()`, `}`]
  if (twin === 'cross_file')
    writeFileSync(
      join(root, 'src/routes/guards.ts'),
      ['export ' + guardDef[0], ...guardDef.slice(1)].join('\n'),
    )
  writeFileSync(
    join(root, 'src/routes/admin.ts'),
    [
      `import { Router } from 'express'`,
      twin === 'cross_file' ? `import { requireAdmin } from './guards'` : '',
      `export const router = Router()`,
      ...(twin === 'cross_file' ? [] : guardDef),
      `export async function listUsers(req, res) { res.json([]) }`,
      `export async function deleteUser(req, res) { res.json({ ok: true }) }`,
      `export async function updateSettings(req, res) { res.json({ ok: true }) }`,
      `router.get('/api/admin/users', ${guard}listUsers)`,
      `router.delete('/api/admin/users/:id', ${guard}deleteUser)`,
      `router.post('${SETTINGS}', ${twin === 'guarded' ? guard : ''}updateSettings)`,
    ].join('\n'),
  )
  return root
}

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: {
      'content-type': 'application/json',
      ...(anon ? {} : { authorization: `Bearer t-${actorPersona}` }),
    },
    requestBody,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (personas.find(p => p.id === actorPersona)?.role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/**
 * The round: guarded-sibling witness (admin 2xx / member 403 or 200 on `GET /api/admin/users`), the admin control
 * write, the before read, the member probe write carrying the host marker, the anonymous control, the after read.
 */
function round(opts: { readonly memberSibling: number; readonly probeStatus: number }) {
  const denied = { error: 'forbidden' }
  const landed = opts.probeStatus === 200
  return [
    // WRU-K4c: a substantive admin read the member is forbidden is the wire admin > member order (no role ladder).
    ex('sib-own', 1, 'owner', 'GET', '/api/admin/users', 200, [
      { id: 'u-1001', email: 'admin@example.test' },
    ]),
    ex('sib-mem', 2, 'member', 'GET', '/api/admin/users', opts.memberSibling, denied),
    ex(
      'priv',
      3,
      'owner',
      'POST',
      SETTINGS,
      200,
      { motd: 'owner-set' },
      {
        roleTag: 'privilegedControl',
        body: { motd: 'owner-set' },
      },
    ),
    ex(
      'before',
      4,
      'owner',
      'GET',
      SETTINGS,
      200,
      { motd: 'owner-set' },
      { roleTag: 'beforeRead' },
    ),
    ex('probe', 5, 'member', 'POST', SETTINGS, opts.probeStatus, landed ? { motd: MARK } : denied, {
      roleTag: 'probe',
      body: { motd: MARK },
    }),
    ex(
      'anon',
      6,
      'anonymous',
      'POST',
      SETTINGS,
      401,
      { error: 'unauthenticated' },
      {
        body: { motd: 'anon' },
      },
    ),
    ex(
      'after',
      7,
      'owner',
      'GET',
      SETTINGS,
      200,
      { motd: landed ? MARK : 'owner-set' },
      {
        roleTag: 'afterRead',
      },
    ),
  ]
}

async function settle(
  repo: string,
  exchanges: RecordedProveExchange[],
): Promise<{
  readonly out: Awaited<ReturnType<typeof settleProveIntraTenantRbac>>
  readonly premise: IntraTenantRbacInput['premise'] | null
  readonly counters: ReadonlyMap<string, number>
}> {
  const kernel = createProveHostKernel()
  const counters = new Map<string, number>()
  let premise: IntraTenantRbacInput['premise'] | null = null
  const out = await settleProveIntraTenantRbac(
    {
      kernel,
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      guardAnchors: camGuardAnchorPortOf(repo, () => undefined),
      scriptGuardAnchor: null,
      kernelSnapshots: {
        kind: 'bound',
        onRbacKernel: input => void (premise = input.premise ?? null),
        onTenancyCanaryEvaluated: () => undefined,
        onNonAuthzEvaluated: () => undefined,
        onHeaderContractEvaluated: () => undefined,
        onCausalProofEvaluated: () => undefined,
        onScenarioOracleEvaluated: () => undefined,
      },
      onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
  )
  return { out, premise, counters }
}

describe('RBAC: unguarded route binds its attested same-file guarded sibling (untouched kernel)', () => {
  it('vulnerable twin: the verified sibling guard binds as the target premise and the kernel CONFIRMS', async t => {
    const res = await settle(adminRepo(t, 'vuln'), round({ memberSibling: 403, probeStatus: 200 }))
    assert.equal(res.out.confirmed, true, `${res.out.reasonCode}: ${res.out.hint}`)
    const p = res.premise
    assert.ok(p?.kind === 'whitebox_guard', JSON.stringify(p))
    assert.deepEqual(
      [p.scope, p.requiredRole, p.operationKey, p.file, p.line],
      ['target', 'admin', `POST ${SETTINGS}`, 'src/routes/admin.ts', 11],
    )
    assert.match(p.guardPattern, /requireAdmin \(admin\)/)
    assert.equal(res.counters.get('coding_prove.guard_anchor.auto_resolved'), 1)
  })

  it('clean twin 1: the route enforces the guard (member 403 on the target) -> REJECTED', async t => {
    const res = await settle(
      adminRepo(t, 'guarded'),
      round({ memberSibling: 403, probeStatus: 403 }),
    )
    assert.equal(res.out.confirmed, false)
    // No host short-circuit: the kernel's own probe gate refuses the 403 under the bound premise.
    assert.equal(res.out.reasonCode, 'probe_not_ok', JSON.stringify(res.out))
  })

  it('clean twin 2: no guarded sibling (member legitimately allowed) -> REJECTED with the unresolved auto-guard fact', async t => {
    const res = await settle(adminRepo(t, 'open'), round({ memberSibling: 200, probeStatus: 200 }))
    assert.equal(res.out.confirmed, false)
    assert.equal(res.premise, null)
    assert.equal(res.out.reasonCode, 'missing_role_restriction_premise')
    assert.match(res.out.hint ?? '', /auto_guard_anchor_unresolved=no_verified_route_guard/)
  })

  it('variant: a vacuous sibling guard binds nothing (0 FP)', async t => {
    const res = await settle(
      adminRepo(t, 'vacuous'),
      round({ memberSibling: 403, probeStatus: 200 }),
    )
    assert.equal(res.out.confirmed, false)
    assert.equal(res.premise, null)
    assert.equal(res.out.reasonCode, 'missing_role_restriction_premise')
    assert.match(res.out.hint ?? '', /auto_guard_anchor_unresolved=/)
  })

  it('variant: an imported (cross-file) denying sibling guard resolves and the kernel CONFIRMS', async t => {
    const res = await settle(
      adminRepo(t, 'cross_file'),
      round({ memberSibling: 403, probeStatus: 200 }),
    )
    assert.equal(res.out.confirmed, true, `${res.out.reasonCode}: ${res.out.hint}`)
    assert.ok(res.premise?.kind === 'whitebox_guard', JSON.stringify(res.premise))
    assert.equal(res.premise.requiredRole, 'admin')
  })
})
