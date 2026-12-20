/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for Council #52 Move 5 W0 (RBAC capture + guard resolution), every verdict
 * judged by the UNTOUCHED `intra_tenant_rbac` kernel / AST verifier:
 *   (1) host auto-captured `LiveRoleDenialLedger` witnesses settle a vulnerable member write through
 *       `settleProveIntraTenantRbac` (`coding_prove.rbac.live_denial_witness_recorded`), including the three Wave-3
 *       capture gaps: a sibling pair recorded from the proof round's own broker hops (same fact-log ids), a member
 *       `/me` read that preceded the denial (round-sourced `memberAlive`), and a declared tenant spelling that differs
 *       from the ledger's case-folded key; clean twins (no denial, no readback, 401 without a same-generation alive,
 *       unanchored alive) are rejected (0 FP);
 *   (2) a TS role guard imported across files (relative, `.js`-mapped, tsconfig `paths`, re-export chain, imported
 *       role enum) verifies with `rbac.cam_guard_anchor.cross_file_policy_verified`; import cycles, external packages and
 *       vacuous imported guards bind nothing;
 *   (3) De Morgan-safe positive conjunctions (`return admin and active`, a bare Ruby `admin? && active?`) verify, while
 *       `if !admin && !owner: 403` / `if !admin && cond: 403` and Ruby `return active and admin` stay disjunctive.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  CAM_GUARD_CROSS_FILE_POLICY_VERIFIED,
  camGuardAnchorPortOf,
  type CamGuardAnchorCounter,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const MARK = 'kovo_rb_c52e2e0a1b2c3d4e5f60718293a4'
const ME = { id: 'usr-member-3', email: 'member@example.test' }
const CUSTODY: Readonly<Record<string, readonly string[]>> = {
  owner: ['owner@example.test'],
  member: ['member@example.test'],
}
const WITNESS_RECORDED = 'coding_prove.rbac.live_denial_witness_recorded'

interface Scenario {
  /** Declared persona tenant spelling (the ledger keys the case-folded one). */
  readonly tenant?: string
  /** Where the sibling owner 200 / member denial pair was recorded. */
  readonly sibling?: 'before_round' | 'in_round' | 'none'
  readonly memberSiblingStatus?: number
  /** The member's custody-anchored `/me` read: after the denial (ledger alive), before it, or absent. */
  readonly alive?: 'after_denial' | 'before_denial' | 'none'
  /** Round-local member `/me` read (after every injected witness). */
  readonly roundMe?: 'anchored' | 'unanchored' | 'none'
  readonly readbackLands?: boolean
}

let n = 0
function settleScenario(sc: Scenario) {
  const tenant = sc.tenant ?? 'tenant-a'
  const personas = [
    { id: 'owner', tenant, role: 'admin' },
    { id: 'member', tenant, role: 'member' },
  ]
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: tenant.toLowerCase(),
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      sessionGeneration: `gen-${who}`,
      ...o,
    })
  const run = (n += 1)
  const memberStatus = sc.memberSiblingStatus ?? 403
  const memberAllowed = memberStatus >= 200 && memberStatus < 300
  const memberBody = memberAllowed
    ? { id: 'prj-owner-77', name: 'roadmap' }
    : { error: 'forbidden' }
  const denial = { status: memberStatus, responseBody: JSON.stringify(memberBody) }
  const meBody = JSON.stringify(ME)
  if (sc.alive === 'before_denial')
    live(`w${run}-me`, 'member', { pathAndQuery: '/api/me', responseBody: meBody })
  if ((sc.sibling ?? 'before_round') === 'before_round') {
    live(`w${run}-own`, 'owner', {})
    live(`w${run}-mem`, 'member', denial)
  }
  if ((sc.alive ?? 'after_denial') === 'after_denial')
    live(`w${run}-alive`, 'member', { pathAndQuery: '/api/me', responseBody: meBody })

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
      requestHeaders: { accept: 'application/json' },
      requestBody,
      requestJson: extra.body,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(responseJson),
      responseJson,
      actorPersona,
      actorTenant: anon ? null : tenant,
      actorRole: anon ? null : (personas.find(p => p.id === actorPersona)?.role ?? null),
      credentialFingerprint: anon ? null : `fp-${actorPersona}`,
      usedHandles: [],
      ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
    } as RecordedProveExchange
  }
  const landed = sc.readbackLands ?? true
  const round: RecordedProveExchange[] = []
  if (sc.sibling === 'in_round') {
    // The round's sibling hops ride the run broker: the ledger records them under the SAME fact-log ids.
    round.push(
      ex(`r${run}-own`, round.length + 1, 'owner', 'GET', ENTITY, 200, {
        id: 'prj-owner-77',
        name: 'roadmap',
      }),
    )
    live(`r${run}-own`, 'owner', {})
    round.push(
      ex(`r${run}-mem`, round.length + 1, 'member', 'GET', ENTITY, denial.status, memberBody),
    )
    live(`r${run}-mem`, 'member', denial)
  }
  if ((sc.roundMe ?? 'none') !== 'none') {
    const me = sc.roundMe === 'anchored' ? ME : { id: 'usr-member-3', plan: 'pro' }
    round.push(ex(`r${run}-me`, round.length + 1, 'member', 'GET', '/api/me', 200, me))
    if (sc.roundMe === 'anchored' && sc.sibling === 'in_round')
      live(`r${run}-me`, 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(me) })
  }
  const s = () => round.length + 1
  round.push(
    ex(
      `r${run}-priv`,
      s(),
      'owner',
      'PUT',
      SETTINGS,
      200,
      { ok: true, id: 'prj-owner-77' },
      {
        roleTag: 'privilegedControl',
        body: { title: 'owner-set' },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-before`,
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      { id: 'prj-owner-77', title: 'owner-set' },
      {
        roleTag: 'beforeRead',
      },
    ),
  )
  round.push(
    ex(
      `r${run}-probe`,
      s(),
      'member',
      'PUT',
      SETTINGS,
      200,
      { ok: true, id: 'prj-owner-77' },
      {
        roleTag: 'probe',
        body: { title: MARK },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-anon`,
      s(),
      'anonymous',
      'PUT',
      SETTINGS,
      401,
      { error: 'unauthenticated' },
      {
        body: { title: 'owner-set' },
      },
    ),
  )
  round.push(
    ex(
      `r${run}-after`,
      s(),
      'owner',
      'GET',
      ENTITY,
      200,
      {
        id: 'prj-owner-77',
        title: landed ? MARK : 'owner-set',
      },
      { roleTag: 'afterRead' },
    ),
  )
  const counters = new Map<string, number>()
  return settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      guardAnchors: { kind: 'unavailable', reason: 'test_no_repo' },
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string) => void counters.set(k, (counters.get(k) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: preRoundFactLogTestSeq(() => round),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
  ).then(out => ({ out, counters }))
}

describe('C52 (1): host auto-captured live role-denial witnesses settle via the untouched kernel', () => {
  const confirmedCases: readonly [string, Scenario, string][] = [
    ['ledger pair recorded before the round, alive after the denial', {}, 'ledger'],
    [
      "sibling pair recorded from the round's own broker hops (same fact-log ids)",
      { sibling: 'in_round', alive: 'none', roundMe: 'anchored' },
      'ledger',
    ],
    [
      "member /me read preceded the denial: the round's anchored /me is the memberAlive",
      { alive: 'before_denial', roundMe: 'anchored' },
      'round',
    ],
    [
      "declared tenant spelling differs from the ledger's case-folded key",
      { tenant: 'Tenant-A' },
      'ledger',
    ],
  ]
  for (const [name, sc, aliveSource] of confirmedCases) {
    it(`vulnerable twin: ${name} -> CONFIRMED (1/1)`, async () => {
      const { out, counters } = await settleScenario(sc)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.equal(
        (out.receipt?.evidence as { premiseKind?: string }).premiseKind,
        'dynamic_sibling_denial',
      )
      assert.equal(counters.get(WITNESS_RECORDED), 1)
      assert.equal(counters.get(`coding_prove.rbac.live_denial_alive.${aliveSource}`), 1)
    })
  }

  it("in-round witness hops stay the round's own exchanges (never a duplicate transcript id)", async () => {
    const { counters } = await settleScenario({
      sibling: 'in_round',
      alive: 'none',
      roundMe: 'anchored',
    })
    assert.equal(counters.get('coding_prove.rbac.live_denial_witness_in_round'), 1)
  })

  const rejectedCases: readonly [string, Scenario, RegExp][] = [
    [
      'member legitimately allowed on the sibling (no denial pair)',
      { memberSiblingStatus: 200 },
      /missing_role_restriction_premise/,
    ],
    ['write never landed (no marker readback)', { readbackLands: false }, /.+/],
    [
      '401 witness with only a round-sourced (generation-unknown) alive',
      { memberSiblingStatus: 401, alive: 'before_denial', roundMe: 'anchored' },
      /missing_role_restriction_premise/,
    ],
    [
      "round /me read not anchored by the member's custody",
      { alive: 'before_denial', roundMe: 'unanchored' },
      /missing_role_restriction_premise/,
    ],
    [
      'no post-denial alive anywhere',
      { alive: 'before_denial' },
      /missing_role_restriction_premise/,
    ],
  ]
  for (const [name, sc, code] of rejectedCases) {
    it(`clean twin: ${name} -> REJECTED (0/1 FP)`, async () => {
      const { out, counters } = await settleScenario(sc)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode, code)
      if (sc.readbackLands !== false) assert.equal(counters.get(WITNESS_RECORDED), undefined)
    })
  }

  it('surfaces the first failed live-premise check as a counter', async () => {
    const { counters } = await settleScenario({ alive: 'before_denial', roundMe: 'unanchored' })
    assert.equal(counters.get('coding_prove.rbac.live_premise_unresolved.missing_actor_subject'), 1)
  })
})

function repo(t: TestContext, files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'c52-guards-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function verifierOf(root: string) {
  const counters: CamGuardAnchorCounter[] = []
  const port = camGuardAnchorPortOf(root, c => void counters.push(c))
  if (port.kind !== 'mounted') throw new Error('port not mounted')
  const verify = (anchor: string) =>
    port.verify({ anchor, operationKey: 'POST /api/admin/settings', scope: 'target' })
  return { verify, counters }
}

const routeFile = (spec: string, name = 'requireAdmin'): readonly string[] => [
  `import { Router } from 'express'`,
  `import { ${name} } from '${spec}'`,
  `export const router = Router()`,
  `router.post('/api/admin/settings', ${name}, (req, res) => res.json({ ok: true }))`, // 4
]
const DENYING_GUARD = [
  `export function requireAdmin(req: any, res: any, next: () => void) {`,
  `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
  `  next()`,
  `}`,
]

describe('C52 (2): cross-file TS role guards resolve through host module resolution (cycle-safe)', () => {
  const verifiedCases: readonly [string, Readonly<Record<string, readonly string[]>>][] = [
    [
      'relative import',
      { 'src/routes/admin.ts': routeFile('./guards'), 'src/routes/guards.ts': DENYING_GUARD },
    ],
    [
      'ESM `.js`-mapped specifier',
      {
        'src/routes/admin.ts': routeFile('../auth/guards.js'),
        'src/auth/guards.ts': DENYING_GUARD,
      },
    ],
    [
      'tsconfig `paths` alias',
      {
        'tsconfig.json': [
          JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@/*': ['src/*'] } } }),
        ],
        'src/routes/admin.ts': routeFile('@/auth/guards'),
        'src/auth/guards.ts': DENYING_GUARD,
      },
    ],
    [
      'barrel re-export chain + renamed re-export',
      {
        'src/routes/admin.ts': routeFile('../auth', 'adminOnly'),
        'src/auth/index.ts': [`export { requireAdmin as adminOnly } from './role'`],
        'src/auth/role.ts': [`export * from './impl'`],
        'src/auth/impl.ts': DENYING_GUARD,
      },
    ],
    [
      "role enum imported in the guard's own module scope",
      {
        'src/routes/admin.ts': routeFile('./guards'),
        'src/routes/roles.ts': [`export enum Role { ADMIN = 'admin', MEMBER = 'member' }`],
        'src/routes/guards.ts': [
          `import { Role } from './roles'`,
          `export const requireAdmin = (req: any, res: any, next: () => void) => {`,
          `  if (req.user.role !== Role.ADMIN) return res.status(403).end()`,
          `  next()`,
          `}`,
        ],
      },
    ],
  ]
  // Shared-binder parity (pmr-c4ccbee6f232): the anchor verifier binds through `import-graph.ts` (the same table the
  // policy model's callee guards read), so default, CommonJS and namespace-member bindings resolve here too.
  const routeVia = (importLine: string, gate: string): readonly string[] => [
    `import { Router } from 'express'`,
    importLine,
    `export const router = Router()`,
    `router.post('/api/admin/settings', ${gate}, (req, res) => res.json({ ok: true }))`, // 4
  ]
  const sharedBinderCases: readonly [string, Readonly<Record<string, readonly string[]>>][] = [
    [
      'default import of an `export default function` guard',
      {
        'src/routes/admin.ts': routeVia(`import adminGate from './guards'`, 'adminGate'),
        'src/routes/guards.ts': DENYING_GUARD.map(l => l.replace(/^export /, 'export default ')),
      },
    ],
    [
      'default import of `export default <local>` behind a barrel',
      {
        'src/routes/admin.ts': routeVia(`import { gate } from '../auth'`, 'gate'),
        'src/auth/index.ts': [`export { default as gate } from './role'`],
        'src/auth/role.ts': [
          ...DENYING_GUARD.map(l => l.replace(/^export /, '')),
          `export default requireAdmin`,
        ],
      },
    ],
    [
      'CommonJS `require` destructured binding',
      {
        'src/routes/admin.ts': routeVia(
          `const { requireAdmin } = require('./guards')`,
          'requireAdmin',
        ),
        'src/routes/guards.ts': DENYING_GUARD,
      },
    ],
    [
      'namespace-import member middleware',
      {
        'src/routes/admin.ts': routeVia(
          `import * as guards from './guards'`,
          'guards.requireAdmin',
        ),
        'src/routes/guards.ts': DENYING_GUARD,
      },
    ],
  ]
  for (const [name, files] of [...verifiedCases, ...sharedBinderCases]) {
    it(`verifies: ${name}`, t => {
      const { verify, counters } = verifierOf(repo(t, files))
      const res = verify('src/routes/admin.ts:4')
      assert.ok(res.verified, JSON.stringify(res))
      assert.equal(res.requiredRole, 'admin')
      assert.ok(counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED), counters.join(','))
    })
  }

  it('a same-file guard never counts as cross-file', t => {
    const { verify, counters } = verifierOf(
      repo(t, {
        'src/routes/admin.ts': [
          `import { Router } from 'express'`,
          `export const router = Router()`,
          ...DENYING_GUARD.map(l => l.replace(/^export /, '')),
          `router.post('/api/admin/settings', requireAdmin, (req, res) => res.json({ ok: true }))`, // 7
        ],
      }),
    )
    assert.ok(verify('src/routes/admin.ts:7').verified)
    assert.ok(!counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED))
  })

  const rejectedCases: readonly [string, Readonly<Record<string, readonly string[]>>, string][] = [
    [
      'import cycle with no definition (a -> b -> a)',
      {
        'src/routes/admin.ts': routeFile('./b'),
        'src/routes/b.ts': [`export { requireAdmin } from './c'`],
        'src/routes/c.ts': [`export { requireAdmin } from './b'`],
      },
      'no_role_guard_ast',
    ],
    [
      'external package guard (node_modules is never trusted)',
      {
        'src/routes/admin.ts': routeFile('authz-kit'),
        'node_modules/authz-kit/package.json': [
          JSON.stringify({ name: 'authz-kit', main: 'index.js' }),
        ],
        'node_modules/authz-kit/index.js': DENYING_GUARD,
      },
      'no_role_guard_ast',
    ],
    [
      'imported guard without a deny exit',
      {
        'src/routes/admin.ts': routeFile('./guards'),
        'src/routes/guards.ts': [
          `export function requireAdmin(req: any, res: any, next: () => void) {`,
          `  if (req.user.role !== 'admin') console.log('not admin')`,
          `  next()`,
          `}`,
        ],
      },
      'vacuous_guard',
    ],
    ['missing module', { 'src/routes/admin.ts': routeFile('./nowhere') }, 'no_role_guard_ast'],
    [
      'namespace member the module does not export',
      {
        'src/routes/admin.ts': [
          `import { Router } from 'express'`,
          `import * as guards from './guards'`,
          `export const router = Router()`,
          `router.post('/api/admin/settings', guards.adminOnly, (req, res) => res.json({ ok: true }))`, // 4
        ],
        'src/routes/guards.ts': DENYING_GUARD,
      },
      'no_role_guard_ast',
    ],
  ]
  for (const [name, files, reason] of rejectedCases) {
    it(`binds nothing: ${name}`, t => {
      const { verify, counters } = verifierOf(repo(t, files))
      assert.deepEqual(verify('src/routes/admin.ts:4'), { verified: false, reason })
      assert.ok(!counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED))
    })
  }
})

describe('C52 (3): De Morgan-safe positive conjunctions in cross-file polyglot policies', () => {
  const drf = (t: TestContext, body: readonly string[]) =>
    repo(t, {
      'api/views.py': [
        'from rest_framework import viewsets',
        'from .permissions import IsTenantAdmin',
        '',
        '',
        'class WebhookViewSet(viewsets.ModelViewSet):',
        '    permission_classes = [IsTenantAdmin]',
        '',
        '    def create(self, request):', // 8
        "        return Response({'ok': True})",
      ],
      'api/permissions.py': [
        'from rest_framework.permissions import BasePermission',
        '',
        '',
        'class IsTenantAdmin(BasePermission):',
        '    def has_permission(self, request, view):',
        ...body,
      ],
    })
  const rails = (t: TestContext, body: readonly string[]) =>
    repo(t, {
      'config/routes.rb': [
        'Rails.application.routes.draw do',
        '  resources :webhooks, only: [:create]',
        'end',
      ],
      'app/controllers/webhooks_controller.rb': [
        'class WebhooksController < ApplicationController',
        '  def create', // 2
        '    @webhook = Webhook.new(webhook_params)',
        '    authorize @webhook',
        '    @webhook.save!',
        '    render json: @webhook',
        '  end',
        'end',
      ],
      'app/policies/webhook_policy.rb': [
        'class WebhookPolicy < ApplicationPolicy',
        '  def create?',
        ...body,
        '  end',
        'end',
      ],
    })
  const verifyAt = (root: string, anchor: string) => {
    const port = camGuardAnchorPortOf(root, () => undefined)
    if (port.kind !== 'mounted') throw new Error('port not mounted')
    return port.verify({ anchor, operationKey: 'POST /webhooks', scope: 'target' })
  }

  it('verifies `return admin and active` (Python) and a bare Ruby `admin? && active?` predicate', t => {
    const py = verifyAt(
      drf(t, ["        return request.user.role == 'admin' and request.user.is_active"]),
      'api/views.py:8',
    )
    assert.ok(py.verified, JSON.stringify(py))
    assert.equal(py.requiredRole, 'admin')
    const rb = verifyAt(
      rails(t, ['    @user.admin? && @user.active?']),
      'app/controllers/webhooks_controller.rb:2',
    )
    assert.ok(rb.verified, JSON.stringify(rb))
    assert.equal(rb.requiredRole, 'admin')
  })

  const disjunctive: readonly [string, readonly string[]][] = [
    [
      '`if !admin && !owner: 403` (grants admin || owner)',
      [
        "        if request.user.role != 'admin' and request.user.role != 'owner':",
        '            raise PermissionDenied()',
      ],
    ],
    [
      '`if !admin && cond: 403` (grants admin || !cond)',
      [
        "        if request.user.role != 'admin' and view.action != 'list':",
        '            raise PermissionDenied()',
      ],
    ],
    [
      'a negated conjunct in a returned grant',
      ["        return request.user.is_active and not request.user.role != 'admin'"],
    ],
    [
      'a mixed `and` / `or` returned grant',
      [
        "        return request.user.role == 'admin' and request.user.is_active or view.action == 'list'",
      ],
    ],
  ]
  for (const [name, body] of disjunctive) {
    it(`pins disjunctive (0 FP): ${name}`, t => {
      assert.deepEqual(verifyAt(drf(t, body), 'api/views.py:8'), {
        verified: false,
        reason: 'cross_file_policy_unverified',
      })
    })
  }

  it('pins disjunctive (0 FP): Ruby `return active and admin` parses as `(return active) and admin`', t => {
    assert.deepEqual(
      verifyAt(
        rails(t, ['    return @user.active? and @user.admin?']),
        'app/controllers/webhooks_controller.rb:2',
      ),
      { verified: false, reason: 'cross_file_policy_unverified' },
    )
  })
})
