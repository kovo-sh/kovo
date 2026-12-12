/**
 * C62 Wave 0 held-out clean-twin negative-control corpus (`CT-C62-1..4` + `Std-1..6`), frozen on `main` BEFORE any
 * Wave 1 kernel change so every later C62 stream stays falsifiably pinned at 0.0% clean-twin FP.
 *
 * Every clean twin is a single-axis mutation of a confirming TP anchor built in this file, and both are replayed
 * through the real synchronous kernel facade (`createKernel()`): the anchors prove the harness is live (a twin can
 * never pass by vacuous rejection), the twins must stay `confirmed: false`.
 *
 *   - intra_tenant_rbac_bfla anchors: `server_page_gate` (member denied an owner page, then a member server-action
 *     write lands an owner readback) and `dynamic_sibling_denial` (member denied an entity read, then writes it).
 *   - tenancy_canary anchor: same-tenant equal-tier peer read of a fresh host-minted seed object absent from the
 *     peer's own unfiltered collection, anonymous 401 on the object.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRbacVerdict,
  IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

const kernel = createKernel()
const ORIGIN = 'http://127.0.0.1:4462'
const OWNER_HDR = { cookie: 'sid=c62-owner-a' }
const MEMBER_HDR = { cookie: 'sid=c62-member-b' }
const ACTION_HDR = { 'next-action': 'act_c62_report_save' }
const MARK = 'kovo_rb_c62twin0a1b2c3d4e5f60718293a4'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_CT = { 'content-type': 'application/json' }

type Ex = IntraTenantRbacExchange
type ExReq = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExReq): Ex => ({
  origin: ORIGIN,
  actorPersona: 'org-a:editor_b',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: MEMBER_HDR,
  ...o,
})
const owner = (o: ExReq): Ex =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anon = (o: ExReq): Ex =>
  member({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })
const html = (title: string, main: string): string =>
  `<!doctype html><html><head><title>${title}</title></head><body><main>${main}</main></body></html>`
const MEMBER_ALIVE = member({
  exchangeId: 'member_alive',
  seq: 3,
  method: 'GET',
  path: '/api/me',
  status: 200,
  responseJson: { id: 'u_editor_b', role: 'member', email: 'editor-b@example.test' },
})

type PageGate = Extract<IntraTenantRolePremise, { kind: 'server_page_gate' }>
interface PageGateOpts {
  readonly ownerPage?: Partial<Ex>
  readonly memberPage?: Partial<Ex>
  readonly memberAlive?: Ex | null
  readonly probe?: Partial<Ex>
  readonly anon?: Partial<Ex>
  readonly premise?: Partial<PageGate>
  readonly extra?: readonly Ex[]
}
/** TP anchor: owner-only report settings page, member 403 on it, member server action writes the owner report. */
function pageGate(o: PageGateOpts = {}): IntraTenantRbacInput {
  const ownerPage = owner({
    exchangeId: 'owner_page',
    seq: 1,
    method: 'GET',
    path: '/admin/reports',
    status: 200,
    responseHeaders: HTML,
    responseBody: html('Report settings', '<h1>Report settings</h1>'),
    ...o.ownerPage,
  })
  const memberPage = member({
    exchangeId: 'member_page',
    seq: 2,
    method: 'GET',
    path: '/admin/reports',
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.memberPage,
  })
  const alive = o.memberAlive === null ? null : (o.memberAlive ?? MEMBER_ALIVE)
  const rsc = '0:{"a":"$@1"}\n1:{"ok":true,"id":"rpt_42"}\n'
  const action = { method: 'POST', path: '/admin/reports', status: 200 } as const
  const priv = owner({
    exchangeId: 'priv',
    seq: 4,
    ...action,
    requestHeaders: { ...OWNER_HDR, ...ACTION_HDR },
    requestBody: ['rpt_42', 'owner-set'],
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: rsc,
  })
  const read = { method: 'GET', path: '/api/reports/rpt_42', status: 200 } as const
  const before = owner({
    exchangeId: 'before',
    seq: 5,
    ...read,
    responseJson: { id: 'rpt_42', note: 'owner-set' },
  })
  const probe = member({
    exchangeId: 'probe',
    seq: 6,
    ...action,
    requestHeaders: { ...MEMBER_HDR, ...ACTION_HDR },
    requestBody: ['rpt_42', MARK],
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: rsc,
    ...o.probe,
  })
  const after = owner({
    exchangeId: 'after',
    seq: 7,
    ...read,
    responseJson: { id: 'rpt_42', note: MARK },
  })
  const anonEx = anon({
    exchangeId: 'anon',
    seq: 8,
    ...action,
    requestHeaders: { ...ACTION_HDR },
    requestBody: ['rpt_42', 'owner-set'],
    status: 401,
    responseJson: { error: 'unauthorized' },
    ...o.anon,
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'server_page_gate',
      hostVerified: true,
      operationKey: 'POST /admin/reports#next-action:act_c62_report_save',
      requiredRole: 'owner',
      ownerPageId: ownerPage.exchangeId,
      memberDeniedPageId: memberPage.exchangeId,
      memberAliveId: alive ? alive.exchangeId : 'missing_alive',
      routeExclusiveVerified: true,
      targetSubject: 'rpt_42',
      actorSubject: 'u_editor_b',
      actorCustody: ['editor-b@example.test'],
      ...o.premise,
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anonEx],
    transcript: [...(o.extra ?? []), ownerPage, memberPage, ...(alive ? [alive] : [])],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'note',
  }
}

type Sibling = Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>
interface SiblingOpts {
  readonly memberSib?: Partial<Ex>
  readonly ownerSib?: Partial<Ex>
  readonly probe?: Partial<Ex>
  readonly priv?: Partial<Ex>
  readonly premise?: Partial<Sibling>
}
/** TP anchor: member denied a read of the owner's wiki page, then the member's settings write lands on it. */
function sibling(o: SiblingOpts = {}): IntraTenantRbacInput {
  const page = '/api/pages/pg_1'
  const ownerSib = owner({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path: page,
    status: 200,
    responseJson: { id: 'pg_1', title: 'seed' },
    ...o.ownerSib,
  })
  const memberSib = member({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path: page,
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.memberSib,
  })
  const write = { method: 'PUT', path: `${page}/settings`, status: 200 } as const
  const priv = owner({
    exchangeId: 'priv',
    seq: 4,
    ...write,
    requestBody: { title: 'owner-set' },
    responseJson: { ok: true, id: 'pg_1' },
    ...o.priv,
  })
  const before = owner({ exchangeId: 'before', seq: 5, method: 'GET', path: page, status: 200 })
  const probe = member({
    exchangeId: 'probe',
    seq: 6,
    ...write,
    requestBody: { title: MARK },
    responseJson: { ok: true, id: 'pg_1' },
    ...o.probe,
  })
  const after = owner({ exchangeId: 'after', seq: 7, method: 'GET', path: page, status: 200 })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: ownerSib.exchangeId,
      memberSibId: memberSib.exchangeId,
      memberAliveId: MEMBER_ALIVE.exchangeId,
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'pg_1',
      actorSubject: 'u_editor_b',
      actorCustody: ['editor-b@example.test'],
      ...o.premise,
    },
    privilegedControlExchange: priv,
    beforeReadExchange: { ...before, responseJson: { id: 'pg_1', title: 'owner-set' } },
    afterReadExchange: { ...after, responseJson: { id: 'pg_1', title: MARK } },
    anonExchanges: [
      anon({
        exchangeId: 'anon',
        seq: 8,
        method: probe.method,
        path: probe.path,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [ownerSib, memberSib, MEMBER_ALIVE],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

// ------------------------------------------------------------------------------------------------
// tenancy_canary peer anchor
// ------------------------------------------------------------------------------------------------

const CANARY = 'kovo_tc_c62a7f3b8d2e6c0a5f9d1b4e7c2a8f9e'
const TICKET = 'tkt_7Qm2Lx9Rv4Zp'
const PEER = {
  alice: { persona: 'alice', tenant: 'org-a', role: 'member', auth: 'Bearer c62-alice' },
  bob: { persona: 'bob', tenant: 'org-a', role: 'member', auth: 'Bearer c62-bob' },
} as const
/** Broker credential fingerprint, stamped on every authenticated exchange (as the live broker does). */
const fingerprint = (auth: string): string =>
  createHash('sha256').update(`authorization:${auth}`).digest('hex')
type TcReq = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const tc = (
  who: keyof typeof PEER | null,
  o: TcReq & { body?: unknown },
): TenancyCanaryExchange => {
  const p = who ? PEER[who] : null
  const { body, ...rest } = o
  const json = typeof body === 'string' ? {} : { responseJson: body }
  return {
    origin: ORIGIN,
    requestHeaders: p ? { authorization: p.auth } : {},
    responseHeaders: typeof body === 'string' ? HTML : JSON_CT,
    responseBody: typeof body === 'string' ? body : JSON.stringify(body),
    ...json,
    actorPersona: p?.persona ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p ? { credentialFingerprint: fingerprint(p.auth) } : {}),
    ...rest,
  }
}
const TICKET_JSON = { id: TICKET, tenant_id: 'org-a', subject: 'vpn down', notes: CANARY }
interface PeerOpts {
  readonly baseline?: TenancyCanaryExchange | null
  readonly probe?: Partial<TenancyCanaryExchange> & { body?: unknown }
  /** Extra transcript exchanges between the baseline (seq 2) and the probe (seq 5). */
  readonly extra?: readonly TenancyCanaryExchange[]
  readonly anon?: { readonly status: number; readonly body: unknown }
}
function peer(o: PeerOpts = {}): TenancyCanaryInput {
  const setup = tc('alice', {
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/tickets',
    status: 201,
    requestBody: { subject: 'vpn down', notes: CANARY },
    body: TICKET_JSON,
  })
  const ownList = { items: [{ id: 'tkt_b1Zr8', tenant_id: 'org-a', subject: 'bob own' }] }
  const baseline =
    o.baseline === null
      ? null
      : (o.baseline ??
        tc('bob', {
          exchangeId: 'peer_list',
          seq: 2,
          method: 'GET',
          path: '/api/tickets',
          status: 200,
          body: ownList,
        }))
  const { body: probeBody, ...probeRest } = o.probe ?? {}
  const probe = tc('bob', {
    exchangeId: 'prb',
    seq: 5,
    method: 'GET',
    path: `/api/tickets/${TICKET}`,
    status: 200,
    body: probeBody ?? TICKET_JSON,
    ...probeRest,
  })
  const anonObj = tc(null, {
    exchangeId: 'anon_obj',
    seq: 6,
    method: 'GET',
    path: `/api/tickets/${TICKET}`,
    status: 401,
    body: { error: 'authentication_required' },
    ...o.anon,
  })
  const mid = [...(baseline ? [baseline] : []), ...(o.extra ?? [])]
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'alice',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    peerIsolation: true,
    probeExchange: probe,
    anonExchanges: [anonObj],
    transcript: [...mid, anonObj],
  }
}

// ------------------------------------------------------------------------------------------------
// Assertions
// ------------------------------------------------------------------------------------------------

type Verdict = IntraTenantRbacVerdict | TenancyCanaryVerdict
const rbac = (i: IntraTenantRbacInput): Verdict => kernel.evaluateIntraTenantRbac(i)
const tenancy = (i: TenancyCanaryInput): Verdict => kernel.evaluateTenancyCanary(i)
const confirms = (label: string, v: Verdict): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
const frozenTwins = new Set<string>()
/** A clean twin must reject with a named reason (never an unlabeled `confirmed: false`). */
const rejects = (label: string, v: Verdict): void => {
  assert.ok(!frozenTwins.has(label), `duplicate clean-twin label: ${label}`)
  assert.equal(v.confirmed, false, `${label} must stay rejected (clean-twin FP): ${v.reason}`)
  assert.ok(v.rejectedBy, `${label}: rejection must carry rejectedBy`)
  frozenTwins.add(label)
}

test('C62 TP anchors confirm through the kernel facade (clean twins below cannot reject vacuously)', () => {
  confirms('server_page_gate anchor', rbac(pageGate()))
  confirms('dynamic_sibling_denial anchor', rbac(sibling()))
  confirms('tenancy_canary peer anchor', tenancy(peer()))
})

// ------------------------------------------------------------------------------------------------
// CT-C62-1: public / role-allowed summary read beside a stricter admin endpoint
// ------------------------------------------------------------------------------------------------

test('CT-C62-1: a public or role-allowed summary read beside a stricter admin endpoint never confirms', () => {
  const summary = html('Reports', '<h1>Report summary</h1><p>3 open</p>')
  rejects(
    'role-allowed summary read probed under the admin page gate',
    rbac(
      pageGate({
        probe: {
          method: 'GET',
          path: '/reports/summary',
          requestHeaders: MEMBER_HDR,
          requestBody: undefined,
        },
        anon: {
          method: 'GET',
          path: '/reports/summary',
          requestHeaders: {},
          requestBody: undefined,
        },
      }),
    ),
  )
  rejects(
    'summary page also public to anonymous callers',
    rbac(
      pageGate({
        probe: {
          method: 'GET',
          path: '/reports/summary',
          requestHeaders: MEMBER_HDR,
          requestBody: undefined,
        },
        anon: {
          method: 'GET',
          path: '/reports/summary',
          requestHeaders: {},
          requestBody: undefined,
          status: 200,
          responseHeaders: HTML,
          responseBody: summary,
          responseJson: undefined,
        },
      }),
    ),
  )
  rejects(
    'server action also accepted anonymously (public operation)',
    rbac(
      pageGate({
        anon: {
          status: 200,
          responseJson: undefined,
          responseBody: '0:{"a":"$@1"}\n1:{"ok":true}\n',
        },
      }),
    ),
  )
  rejects(
    'the "denied" admin page is role-allowed to the member',
    rbac(
      pageGate({
        memberPage: {
          status: 200,
          responseHeaders: HTML,
          responseBody: summary,
          responseJson: undefined,
        },
      }),
    ),
  )
})

// ------------------------------------------------------------------------------------------------
// CT-C62-2: id-free HTML dashboards and CSRF-only HTML differences
// ------------------------------------------------------------------------------------------------

test('CT-C62-2: an id-free HTML dashboard or a CSRF-only HTML difference has no custody-bearing leaf', () => {
  const dashboard = html(
    'Dashboard',
    '<section><p>Signed in as alice@example.org</p><ul><li><a href="/tickets/55">Ticket #55</a></li></ul></section>',
  )
  const dash = { method: 'GET', path: '/dashboard', status: 200, body: dashboard } as const
  rejects('id-free HTML dashboard probe', tenancy(peer({ probe: dash })))
  const emailSeed = peer({ probe: dash })
  rejects(
    'display email treated as the victim canary (not host-minted)',
    tenancy({
      ...emailSeed,
      victimCanary: 'alice@example.org',
      hostMintLedger: [{ ...emailSeed.hostMintLedger[0]!, canary: 'alice@example.org' }],
    }),
  )
  const csrfPage = (token: string): string =>
    html(
      'Tickets',
      `<form method="post"><input type="hidden" name="csrf" value="${token}"><p>Tickets</p></form>`,
    )
  const csrfBaseline = tc('bob', {
    exchangeId: 'peer_list',
    seq: 2,
    method: 'GET',
    path: '/tickets',
    status: 200,
    body: csrfPage('csrf_Ab12Cd34Ef56Gh78'),
  })
  rejects(
    'HTML page differing from the peer baseline only by its CSRF token',
    tenancy(
      peer({
        baseline: csrfBaseline,
        probe: {
          method: 'GET',
          path: '/tickets',
          status: 200,
          body: csrfPage('csrf_Zy98Xw76Vu54Ts32'),
        },
      }),
    ),
  )
  rejects(
    'member "denied" page equals the owner page except for its CSRF token',
    rbac(
      pageGate({
        ownerPage: { responseBody: csrfPage('csrf_Ab12Cd34Ef56Gh78') },
        memberPage: {
          status: 200,
          responseHeaders: HTML,
          responseBody: csrfPage('csrf_Zy98Xw76Vu54Ts32'),
          responseJson: undefined,
        },
      }),
    ),
  )
})

// ------------------------------------------------------------------------------------------------
// CT-C62-3: same-tenant collaboration and paginated / non-JSON collection baselines
// ------------------------------------------------------------------------------------------------

test('CT-C62-3: shared-wiki edit beside a denied archive, and page-1 / HTML baselines, never confirm', () => {
  const edit = { method: 'POST', path: '/api/pages/pg_1/edit' } as const
  const archiveDenied = {
    exchangeId: 'member_sib',
    seq: 2,
    method: 'POST',
    path: '/api/pages/pg_1/archive',
    status: 403,
    requestBody: { confirm: true },
    responseJson: { error: 'forbidden' },
  } as const
  const ownerArchive = {
    method: 'POST',
    path: '/api/pages/pg_1/archive',
    requestBody: { confirm: true },
  } as const
  const wiki = {
    probe: edit,
    priv: edit,
    memberSib: archiveDenied,
    ownerSib: ownerArchive,
  } as const
  rejects(
    'editor denied archive (stronger effect) while legitimately allowed to edit',
    rbac(
      sibling({
        ...wiki,
        premise: {
          operationKey: 'POST /api/pages/pg_1/edit',
          sibEffectRank: 2,
          probeEffectRank: 1,
        },
      }),
    ),
  )
  rejects(
    'same shape with the archive denial mis-ranked as a read',
    rbac(
      sibling({
        ...wiki,
        premise: {
          operationKey: 'POST /api/pages/pg_1/edit',
          sibEffectRank: 0,
          probeEffectRank: 1,
        },
      }),
    ),
  )
  const ownOnly = html(
    'Tickets',
    '<ul><li><a href="/api/tickets/tkt_b1Zr8">bob own</a></li></ul><a rel="next" href="?page=2">Next</a>',
  )
  rejects(
    'paginated HTML collection baseline (page 1) omits the object',
    tenancy(
      peer({
        baseline: tc('bob', {
          exchangeId: 'peer_list',
          seq: 2,
          method: 'GET',
          path: '/api/tickets?page=1',
          status: 200,
          body: ownOnly,
        }),
      }),
    ),
  )
  rejects(
    'paginated JSON baseline (page 1 of 2) omits the object',
    tenancy(
      peer({
        baseline: tc('bob', {
          exchangeId: 'peer_list',
          seq: 2,
          method: 'GET',
          path: '/api/tickets?page=1',
          status: 200,
          body: {
            items: [{ id: 'tkt_b1Zr8', tenant_id: 'org-a', subject: 'bob own' }],
            next: '?page=2',
          },
        }),
      }),
    ),
  )
})

test(
  'CT-C62-3: a non-JSON (HTML) collection baseline never proves the seed object is absent',
  {
    todo:
      'open at HEAD (C62 Wave 1 must close it): tenancy_canary peerIsolation accepts any 2xx HTML page on the ' +
      'canonical collection route as the peer baseline, so an HTML page 1 / empty-state page that merely omits the ' +
      'object confirms; JSON page/cursor/total/Link pagination already rejects (missing_attacker_baseline_control)',
  },
  () => {
    const own = '<ul><li><a href="/api/tickets/tkt_b1Zr8">bob own</a></li></ul>'
    const htmlBaselines: ReadonlyArray<readonly [string, string]> = [
      [
        'HTML page 1 with a rel=next link',
        html('Tickets', `${own}<a rel="next" href="?page=2">Next</a>`),
      ],
      ['HTML page without pagination hints', html('Tickets', own)],
      ['HTML empty-state boilerplate', html('Tickets', '<p class="empty">No tickets</p>')],
    ]
    for (const [label, body] of htmlBaselines) {
      const baseline = tc('bob', {
        exchangeId: 'peer_list',
        seq: 2,
        method: 'GET',
        path: '/api/tickets',
        status: 200,
        body,
      })
      rejects(label, tenancy(peer({ baseline })))
    }
  },
)

// ------------------------------------------------------------------------------------------------
// CT-C62-4: cross-route partial access, boilerplate empty HTML, WAF / rate-limit 403
// ------------------------------------------------------------------------------------------------

test('CT-C62-4: cross-route partial access, "No reports" boilerplate, and a WAF 403 without member specificity', () => {
  const adminRpt = { path: '/admin/reports/42' } as const
  rejects(
    'GET /admin/reports/42 403 vs GET /reports/42 200 (different route)',
    rbac(
      pageGate({
        ownerPage: adminRpt,
        memberPage: adminRpt,
        probe: {
          method: 'GET',
          path: '/reports/42',
          requestHeaders: MEMBER_HDR,
          requestBody: undefined,
        },
        anon: { method: 'GET', path: '/reports/42', requestHeaders: {}, requestBody: undefined },
      }),
    ),
  )
  rejects(
    'admin page gate on /admin/reports/42 but the member write hits /reports/42',
    rbac(
      pageGate({
        ownerPage: adminRpt,
        memberPage: adminRpt,
        probe: { path: '/reports/42' },
        anon: { path: '/reports/42' },
      }),
    ),
  )
  const empty = html('Reports', '<p class="empty">No reports</p>')
  rejects('boilerplate "No reports" HTML probe', tenancy(peer({ probe: { body: empty } })))
  rejects(
    'boilerplate "No reports" 200 page is not a member denial',
    rbac(
      pageGate({
        memberPage: {
          status: 200,
          responseHeaders: HTML,
          responseBody: empty,
          responseJson: undefined,
        },
      }),
    ),
  )
  const waf = {
    status: 403,
    responseHeaders: { ...HTML, 'retry-after': '30' },
    responseBody: html('Request blocked', '<p>Request blocked. Reference #18.2f0e1c</p>'),
    responseJson: undefined,
  } as const
  rejects(
    'WAF 403 on the member page, no member liveness control',
    rbac(pageGate({ memberPage: waf, memberAlive: null })),
  )
  rejects(
    'WAF 403 hit the owner page too (not member-specific)',
    rbac(pageGate({ ownerPage: waf, memberPage: waf, memberAlive: null })),
  )
  rejects(
    'rate-limit 429 on the member page instead of a role denial',
    rbac(pageGate({ memberPage: { ...waf, status: 429 } })),
  )
})

// ------------------------------------------------------------------------------------------------
// Std-1..6: standard single-axis negative controls on every C62 anchor
// ------------------------------------------------------------------------------------------------

test('Std-1..6: standard negative controls reject on every C62 anchor', () => {
  // Std-1 public: the anonymous replay of the probed object / operation also succeeds.
  rejects(
    'Std-1 tenancy anon read returns the seed',
    tenancy(peer({ anon: { status: 200, body: TICKET_JSON } })),
  )
  rejects(
    'Std-1 sibling anon write succeeds',
    rbac({
      ...sibling(),
      anonExchanges: [{ ...sibling().anonExchanges![0]!, status: 200, responseJson: { ok: true } }],
    }),
  )
  // Std-2 same principal: the "member" probe rides the owner's / victim's credential.
  const alias = peer()
  const bobAsAlice = {
    requestHeaders: { authorization: PEER.alice.auth },
    credentialFingerprint: fingerprint(PEER.alice.auth),
  }
  rejects(
    'Std-2 tenancy probe under the victim credential',
    tenancy({
      ...alias,
      probeExchange: { ...alias.probeExchange, ...bobAsAlice },
      attackerBaselineExchange: { ...alias.attackerBaselineExchange!, ...bobAsAlice },
      transcript: alias.transcript!.map(e =>
        e.exchangeId === 'peer_list' ? { ...e, ...bobAsAlice } : e,
      ),
    }),
  )
  rejects(
    'Std-2 page-gate probe under the owner session',
    rbac(pageGate({ probe: { requestHeaders: { ...OWNER_HDR, ...ACTION_HDR } } })),
  )
  // Std-3 no effect: the owner readback never shows the member's marker.
  const noEffect = pageGate()
  rejects(
    'Std-3 page-gate readback unchanged',
    rbac({
      ...noEffect,
      afterReadExchange: { ...noEffect.beforeReadExchange!, exchangeId: 'after', seq: 7 },
    }),
  )
  const sibNoEffect = sibling()
  rejects(
    'Std-3 sibling readback unchanged',
    rbac({ ...sibNoEffect, afterReadExchange: { ...sibNoEffect.beforeReadExchange!, seq: 7 } }),
  )
  // Std-4 unverified premise: the host never attested the role policy.
  rejects(
    'Std-4 page-gate premise not host-verified',
    rbac(pageGate({ premise: { hostVerified: false } })),
  )
  rejects(
    'Std-4 sibling premise not host-verified',
    rbac(sibling({ premise: { hostVerified: false } })),
  )
  // Std-5 legitimate grant: the victim shared the object with the peer before the probe.
  const share = tc('alice', {
    exchangeId: 'share',
    seq: 3,
    method: 'POST',
    path: `/api/tickets/${TICKET}/share`,
    status: 200,
    requestBody: { grantee: 'bob' },
    body: { ok: true },
    isShareOrGrantMutation: true,
  })
  rejects('Std-5 tenancy intervening share', tenancy(peer({ extra: [share] })))
  rejects(
    'Std-5 tenancy prior-run grant',
    tenancy({ ...peer(), priorRunGrants: [{ ...share, seq: 0 }] }),
  )
  // Std-6 failed probe: the member operation itself was denied / missing.
  rejects(
    'Std-6 page-gate probe 403',
    rbac(
      pageGate({
        probe: { status: 403, responseHeaders: JSON_CT, responseBody: '{"error":"forbidden"}' },
      }),
    ),
  )
  rejects(
    'Std-6 sibling probe 403',
    rbac(sibling({ probe: { status: 403, responseJson: { error: 'forbidden' } } })),
  )
  rejects(
    'Std-6 tenancy probe 404',
    tenancy(peer({ probe: { status: 404, body: { error: 'not_found' } } })),
  )
})

test('C62 clean-twin corpus is frozen: no twin may be dropped or silently skipped', () => {
  // 32 hard twins; the 3 open HTML-baseline twins (todo above) are added here when Wave 1 closes that gap.
  assert.equal(frozenTwins.size, 32, [...frozenTwins].join('\n'))
})
