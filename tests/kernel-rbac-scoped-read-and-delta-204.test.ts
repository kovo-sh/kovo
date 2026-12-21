/**
 * C68-W2-K2 (@kernel, hermetic, <5s): `C68-SIGNOFF: h2 + h3`.
 *  - h2 Tier-R2a parent read gate: DELETED from the kernel (R3-05 live clean-twin FP_P0: a parent-route 403 never
 *    proves a child-route role guard); its legacy corpus pins fail closed in `tests/kernel-parity-pin.test.ts`.
 *  - h2 markup custody: owner create-mints and owner-submitted host markers are the only markup custody sources.
 *  - h3: a body-less (`204`) owner write control licenses the write-ancestor tier only with a durable readback delta.
 *  - Host resolver: never emits the retired parent gate; hard 403 witnesses sort first.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-rbac-scoped-read-write-leap-and-bare-204-fp.json`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  ownerMintedCustody,
  readBflaStatesMatch,
} from '../src/server/kernel/support/rbac-wire-readback.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  isHostMarkerToken,
  ownerCreateMints,
  ownerHostMarkers,
} from '../src/server/kernel/support/collection-membership.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c68w2-owner' }
const MEMBER_HDR = { cookie: 'sid=c68w2-member' }
const E = 'prj_8f3a21'
const PARENT = `/api/projects/${E}`
const CHILD = `${PARENT}/secrets`
const SECRET = 'sec_51c0d7'
const MARKER = 'kovo_rb_3f9d0c7a1b2e4f6a8c0d'
const CHILD_JSON = { items: [{ id: SECRET, label: 'db', value: 'hunter2' }] }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

interface GateOpts {
  readonly mint?: Partial<IntraTenantRbacExchange> | null
  readonly ownParent?: Partial<IntraTenantRbacExchange>
  readonly w?: Partial<IntraTenantRbacExchange>
  readonly alive?: Partial<IntraTenantRbacExchange>
  readonly priv?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly reDenied?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
}

/** Resolver fixture (retired parent-gate shape): the member is denied owner-minted `E` but reads its secrets. */
function gateInput(o: GateOpts = {}): IntraTenantRbacInput {
  const mints = [
    ...(o.mint === null
      ? []
      : [
          ownerEx({
            exchangeId: 'owner_create',
            seq: 2,
            method: 'POST',
            path: '/api/projects',
            requestBody: { name: 'payroll' },
            status: 201,
            responseJson: { id: E, name: 'payroll' },
            ...o.mint,
          }),
        ]),
    ownerEx({
      exchangeId: 'owner_create_secret',
      seq: 4,
      method: 'POST',
      path: CHILD,
      requestBody: { label: 'db', value: 'hunter2' },
      status: 201,
      responseJson: { id: SECRET, label: 'db' },
    }),
  ]
  const ownParent = ownerEx({
    exchangeId: 'own_parent',
    seq: 10,
    method: 'GET',
    path: PARENT,
    status: 200,
    responseJson: { id: E, name: 'payroll' },
    ...o.ownParent,
  })
  const w = ex({
    exchangeId: 'member_w',
    seq: 20,
    method: 'GET',
    path: PARENT,
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.w,
  })
  const alive = ex({
    exchangeId: 'member_alive',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member9', email: 'member@example.test' },
    ...o.alive,
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseJson: CHILD_JSON,
    ...o.priv,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 60,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseJson: CHILD_JSON,
    ...o.probe,
  })
  const reDenied = ex({
    exchangeId: 'member_redeny',
    seq: 70,
    method: 'GET',
    path: PARENT,
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.reDenied,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'GET',
    path: CHILD,
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  return {
    probeExchange: probe,
    targetTenant: 'org-a',
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [...mints, ownParent, w, alive, priv, reDenied, anon, ...(o.extra ?? [])],
  }
}
const verdict = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(input)
const rejects = (input: IntraTenantRbacInput, code: string): void => {
  const v = verdict(input)
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('c68-h2 collection-membership leaf: marker grammar, server mints, owner markers', () => {
  assert.equal(isHostMarkerToken(MARKER), true)
  assert.equal(isHostMarkerToken('kovo_rb_short'), false)
  assert.equal(isHostMarkerToken('kovo_xx_3f9d0c7a1b2e4f6a8c0d'), false)
  assert.equal(isHostMarkerToken('kovo_rb_3f9d0c7a1b2e4f6a8c0d!'), false)
  const isId = (k: string) => k === 'id'
  const mint = {
    response: { body: null, json: { id: 'PRJ_1', name: 'x' } },
    requested: new Set(['x']),
  }
  assert.deepEqual([...ownerCreateMints([mint], isId)], ['prj_1'])
  assert.deepEqual([...ownerCreateMints([{ ...mint, requested: new Set(['prj_1']) }], isId)], [])
  assert.deepEqual([...ownerCreateMints([{ ...mint, requested: null }], isId)], [])
  const m = MARKER
  assert.deepEqual([...ownerHostMarkers([new Set([m, 'x'])], [new Set(['y'])])], [m])
  assert.deepEqual([...ownerHostMarkers([new Set([m])], [new Set([m])])], [])
  assert.deepEqual([...ownerHostMarkers([new Set([m])], [null])], [])
})

/** HTML readback pair carrying `leaf` (case-exact) as the only custody candidate. */
function markupFacts(leaf: string, submitter: 'owner' | 'member') {
  const page = `<main><h1>Secrets</h1><p data-k="${leaf}">${leaf}</p></main>`
  const html = { 'content-type': 'text/html' }
  const plant = (submitter === 'owner' ? ownerEx : ex)({
    exchangeId: 'plant',
    seq: 5,
    method: 'POST',
    path: CHILD,
    requestBody: { note: leaf },
    status: 201,
    responseJson: { id: SECRET },
  })
  const priv = ownerEx({ exchangeId: 'priv', seq: 10, method: 'GET', path: CHILD, status: 200 })
  const probe = ex({ exchangeId: 'probe', seq: 20, method: 'GET', path: CHILD, status: 200 })
  const g = buildOracleFactGraph(
    [plant, priv, probe].map(e =>
      e.exchangeId === 'plant' ? e : { ...e, responseHeaders: html, responseBody: page },
    ),
  )
  const f = (id: string) =>
    g.exchangesById.get(
      oracleFactId({ exchangeId: id, seq: id === 'plant' ? 5 : id === 'priv' ? 10 : 20 }),
    )!
  return { all: g.exchanges, priv: f('priv'), probe: f('probe') }
}

test('@kernel c68-h2 markup custody: only owner host markers / create-mints are custody, never a bare leaf', () => {
  const own = markupFacts(MARKER, 'owner')
  const custody = ownerMintedCustody(own.all, own.priv, own.probe)
  assert.ok(custody.has(MARKER))
  assert.equal(readBflaStatesMatch(own.priv, own.probe, custody), true)
  assert.equal(readBflaStatesMatch(own.priv, own.probe), false)
  // A marker the member submitted itself is no owner custody.
  const mem = markupFacts(MARKER, 'member')
  const memCustody = ownerMintedCustody(mem.all, mem.priv, mem.probe)
  assert.equal(memCustody.has(MARKER), false)
  assert.equal(readBflaStatesMatch(mem.priv, mem.probe, memCustody), false)
  // A differential digit leaf (no mint, no marker) never proves custody.
  const digits = markupFacts('acct-90210', 'owner')
  const dc = ownerMintedCustody(digits.all, digits.priv, digits.probe)
  assert.equal(readBflaStatesMatch(digits.priv, digits.probe, dc), false)
})

// ---------------------------------------------------------------------------------------------------------------
// h3: body-less (204) owner write controls
// ---------------------------------------------------------------------------------------------------------------
const W_ENTITY = 'p_ops_17'
interface H3Opts {
  readonly delta?: 'changed' | 'same' | 'none'
}
/** Write-ancestor tier (C62-K3 shape) whose owner sibling PUT answers `204 No Content`. */
function h3Input(o: H3Opts = {}): IntraTenantRbacInput {
  const sibPath = `/api/project/${W_ENTITY}`
  const target = `${sibPath}/cache`
  const delta = o.delta ?? 'changed'
  const readback =
    delta === 'none'
      ? []
      : [
          ownerEx({
            exchangeId: 'owner_pre',
            seq: 5,
            method: 'GET',
            path: sibPath,
            status: 200,
            responseJson: { id: W_ENTITY, name: 'old' },
          }),
          ownerEx({
            exchangeId: 'owner_post',
            seq: 15,
            method: 'GET',
            path: sibPath,
            status: 200,
            responseJson: { id: W_ENTITY, name: delta === 'changed' ? 'ops' : 'old' },
          }),
        ]
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 10,
    method: 'PUT',
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 204,
  })
  const memberSib = ex({
    exchangeId: 'member_sib',
    seq: 20,
    method: 'PUT',
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive = ex({
    exchangeId: 'member_alive',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 50,
    method: 'GET',
    path: target,
    status: 200,
    responseJson: { id: 'cache_17', project: W_ENTITY, entries: 3 },
  })
  const anon = anonEx({ exchangeId: 'anon', seq: 60, method: 'DELETE', path: target, status: 401 })
  const probe = ex({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 80,
    method: 'GET',
    path: target,
    status: 404,
    responseJson: { error: 'not_found' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `${probe.method} ${probe.path}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: W_ENTITY,
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [...readback, ownerSib, memberSib, memberAlive],
    targetTenant: 'org-a',
  }
}

test('@kernel c68-h3 a 204 owner control binds only with a durable host readback delta (else soft_2xx)', () => {
  const tp = verdict(h3Input())
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
  rejects(h3Input({ delta: 'none' }), 'sibling_owner_not_ok')
  rejects(h3Input({ delta: 'same' }), 'sibling_owner_not_ok')
})

test('@kernel r305-review c68-h3 FP: identical caller-self / over-depth / mismatched-query readbacks never prove a 204 delta', () => {
  const sibPath = `/api/project/${W_ENTITY}`
  // Identical JSON whose only non-meta field is caller-self `viewer` (negating readBflaStatesMatch would fail open).
  const identicalCallerSelf = h3Input({ delta: 'none' })
  const callerBody = { id: W_ENTITY, viewer: { id: 'u_owner', role: 'owner' } }
  rejects(
    {
      ...identicalCallerSelf,
      transcript: [
        ownerEx({
          exchangeId: 'owner_pre',
          seq: 5,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseJson: callerBody,
        }),
        ownerEx({
          exchangeId: 'owner_post',
          seq: 15,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseJson: callerBody,
        }),
        ...identicalCallerSelf.transcript!,
      ],
    },
    'sibling_owner_not_ok',
  )
  // Identical JSON deeper than walk depth 8 must fail closed, never report a delta.
  let deep: Record<string, unknown> = { leaf: 'unchanged' }
  for (let i = 0; i < 10; i++) deep = { nested: deep }
  const deepInput = h3Input({ delta: 'none' })
  rejects(
    {
      ...deepInput,
      transcript: [
        ownerEx({
          exchangeId: 'owner_pre',
          seq: 5,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseJson: deep,
        }),
        ownerEx({
          exchangeId: 'owner_post',
          seq: 15,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseJson: deep,
        }),
        ...deepInput.transcript!,
      ],
    },
    'sibling_owner_not_ok',
  )
  // Different query strings on before vs after reads (?view=summary vs ?view=full) cannot prove a 204 delta.
  const queryDrift = h3Input({ delta: 'none' })
  rejects(
    {
      ...queryDrift,
      transcript: [
        ownerEx({
          exchangeId: 'owner_pre',
          seq: 5,
          method: 'GET',
          path: `${sibPath}?view=summary`,
          status: 200,
          responseJson: { id: W_ENTITY, name: 'old' },
        }),
        ownerEx({
          exchangeId: 'owner_post',
          seq: 15,
          method: 'GET',
          path: `${sibPath}?view=full`,
          status: 200,
          responseJson: { id: W_ENTITY, name: 'old', members: 3 },
        }),
        ...queryDrift.transcript!,
      ],
    },
    'sibling_owner_not_ok',
  )
})

test('@kernel r305-review c68-h2 markup custody FP: member-seen ids, tenant ids, post-probe writes, and failed marker requests never prove custody', () => {
  const html = { 'content-type': 'text/html' }
  const pageWith = (val: string) => `<main><h1>Panel</h1><p data-k="${val}">${val}</p></main>`
  // Member already saw an owner-minted public banner id -> excluded from markup custody.
  const bannerCreate = ownerEx({
    exchangeId: 'banner_create',
    seq: 5,
    method: 'POST',
    path: '/api/banners',
    requestBody: { title: 'Welcome' },
    status: 201,
    responseJson: { id: 'ann_100', org: { id: 'org-a' } },
  })
  const memberSaw = ex({
    exchangeId: 'member_saw',
    seq: 8,
    method: 'GET',
    path: '/api/banners',
    status: 200,
    responseJson: { items: [{ id: 'ann_100', title: 'Welcome' }] },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 10,
    method: 'GET',
    path: '/admin/panel',
    status: 200,
    responseHeaders: html,
    responseBody: pageWith('ann_100'),
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 20,
    method: 'GET',
    path: '/admin/panel',
    status: 200,
    responseHeaders: html,
    responseBody: pageWith('ann_100'),
  })
  const g1 = buildOracleFactGraph([bannerCreate, memberSaw, priv, probe])
  const c1 = ownerMintedCustody(
    g1.exchanges,
    g1.exchangesById.get(oracleFactId(priv))!,
    g1.exchangesById.get(oracleFactId(probe))!,
  )
  assert.equal(c1.has('ann_100'), false)
  assert.equal(c1.has('org-a'), false)
  assert.equal(
    readBflaStatesMatch(
      g1.exchangesById.get(oracleFactId(priv))!,
      g1.exchangesById.get(oracleFactId(probe))!,
      c1,
    ),
    false,
  )
  // Post-probe owner write and failed (403) owner marker request credit nothing.
  const lateWrite = ownerEx({
    exchangeId: 'late_write',
    seq: 30,
    method: 'POST',
    path: CHILD,
    requestBody: { note: MARKER },
    status: 201,
    responseJson: { id: 'sec_late99' },
  })
  const failedMarker = ownerEx({
    exchangeId: 'failed_marker',
    seq: 4,
    method: 'POST',
    path: CHILD,
    requestBody: { note: MARKER },
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const g2 = buildOracleFactGraph([failedMarker, priv, probe, lateWrite])
  const c2 = ownerMintedCustody(
    g2.exchanges,
    g2.exchangesById.get(oracleFactId(priv))!,
    g2.exchangesById.get(oracleFactId(probe))!,
  )
  assert.equal(c2.has('sec_late99'), false)
  assert.equal(c2.has(MARKER), false)
})

test('@kernel r305-review2 c68-h2/h3 FP: URL/header reflection and query-drifted 204 all reject', () => {
  // 4. Markup custody: URL-reflected owner-minted ID and header-/substring-reflected markers never prove custody.
  const html = { 'content-type': 'text/html' }
  const projCreate = ownerEx({
    exchangeId: 'proj_create',
    seq: 2,
    method: 'POST',
    path: '/api/projects',
    requestBody: { name: 'payroll' },
    status: 201,
    responseJson: { id: E, name: 'payroll' },
  })
  const echoPage = `<main><h1>${E}</h1><p>Status: active</p></main>`
  const privEcho = ownerEx({
    exchangeId: 'priv_echo',
    seq: 10,
    method: 'GET',
    path: `${PARENT}/status`,
    status: 200,
    responseHeaders: html,
    responseBody: echoPage,
  })
  const probeEcho = ex({
    exchangeId: 'probe_echo',
    seq: 20,
    method: 'GET',
    path: `${PARENT}/status`,
    status: 200,
    responseHeaders: html,
    responseBody: echoPage,
  })
  const gEcho = buildOracleFactGraph([projCreate, privEcho, probeEcho])
  const cEcho = ownerMintedCustody(
    gEcho.exchanges,
    gEcho.exchangesById.get(oracleFactId(privEcho))!,
    gEcho.exchangesById.get(oracleFactId(probeEcho))!,
  )
  assert.equal(cEcho.has(E), false)
  assert.equal(
    readBflaStatesMatch(
      gEcho.exchangesById.get(oracleFactId(privEcho))!,
      gEcho.exchangesById.get(oracleFactId(probeEcho))!,
      cEcho,
    ),
    false,
  )
  // Header-reflected or substring-reflected host marker from the probe principal never proves custody.
  assert.deepEqual([...ownerHostMarkers([new Set([MARKER])], [new Set([`prefix ${MARKER}`])])], [])
  const ownPlant = ownerEx({
    exchangeId: 'own_plant',
    seq: 5,
    method: 'POST',
    path: CHILD,
    requestBody: { note: MARKER },
    status: 201,
    responseJson: { ok: true },
  })
  const memHdr = ex({
    exchangeId: 'mem_hdr',
    seq: 15,
    method: 'GET',
    path: '/api/ping',
    requestHeaders: { ...MEMBER_HDR, 'x-note': MARKER },
    status: 200,
    responseJson: { ok: true },
  })
  const markPage = `<main><p>${MARKER}</p></main>`
  const privMark = ownerEx({
    exchangeId: 'priv_mark',
    seq: 18,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseHeaders: html,
    responseBody: markPage,
  })
  const probeMark = ex({
    exchangeId: 'probe_mark',
    seq: 22,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseHeaders: html,
    responseBody: markPage,
  })
  const gMark = buildOracleFactGraph([ownPlant, memHdr, privMark, probeMark])
  const cMark = ownerMintedCustody(
    gMark.exchanges,
    gMark.exchangesById.get(oracleFactId(privMark))!,
    gMark.exchangesById.get(oracleFactId(probeMark))!,
  )
  assert.equal(cMark.has(MARKER), false)
  // 5. H3: query-addressed 204 owner write cannot use bracketing reads of a different query selector.
  const qH3 = h3Input({ delta: 'none' })
  const sibPath = `/api/project/${W_ENTITY}`
  rejects(
    {
      ...qH3,
      transcript: [
        ownerEx({
          exchangeId: 'owner_pre',
          seq: 5,
          method: 'GET',
          path: `${sibPath}?slot=other`,
          status: 200,
          responseJson: { id: W_ENTITY, name: 'old' },
        }),
        ownerEx({
          exchangeId: 'owner_post',
          seq: 15,
          method: 'GET',
          path: `${sibPath}?slot=other`,
          status: 200,
          responseJson: { id: W_ENTITY, name: 'changed' },
        }),
        ...qH3.transcript!.map(e =>
          e.exchangeId === 'owner_sib' || e.exchangeId === 'member_sib'
            ? { ...e, path: `${sibPath}?slot=target` }
            : e,
        ),
      ],
    },
    'sibling_owner_not_ok',
  )
})

test('@kernel r305-review3 c68-h2/h3 FP: laundered peer/pre-existing markup custody and short-id reflection all reject', () => {
  // 6. Markup custody: peer lower-role created item or pre-existing owner-read item echoed in a later owner write rejects.
  const html = { 'content-type': 'text/html' }
  const peerCreate = ex({
    exchangeId: 'peer_create',
    seq: 1,
    actorPersona: 'org-a:member-b',
    actorRole: 'member',
    requestHeaders: { cookie: 'sid=c68w2-member-b' },
    method: 'POST',
    path: '/api/announcements',
    requestBody: { title: 'Notice' },
    status: 201,
    responseJson: { id: 'ann_777', title: 'Notice' },
  })
  const ownerSync = ownerEx({
    exchangeId: 'owner_sync',
    seq: 3,
    method: 'POST',
    path: '/api/notifications/sync',
    requestBody: { scope: 'all' },
    status: 200,
    responseJson: { id: 'sync_1', docId: 'ann_777' },
  })
  const annPage = '<main><h1>Notices</h1><p>ann_777</p></main>'
  const privAnn = ownerEx({
    exchangeId: 'priv_ann',
    seq: 10,
    method: 'GET',
    path: '/admin/notices',
    status: 200,
    responseHeaders: html,
    responseBody: annPage,
  })
  const probeAnn = ex({
    exchangeId: 'probe_ann',
    seq: 20,
    method: 'GET',
    path: '/admin/notices',
    status: 200,
    responseHeaders: html,
    responseBody: annPage,
  })
  const gPeer = buildOracleFactGraph([peerCreate, ownerSync, privAnn, probeAnn])
  const cPeer = ownerMintedCustody(
    gPeer.exchanges,
    gPeer.exchangesById.get(oracleFactId(privAnn))!,
    gPeer.exchangesById.get(oracleFactId(probeAnn))!,
  )
  assert.equal(cPeer.has('ann_777'), false)
  assert.equal(
    readBflaStatesMatch(
      gPeer.exchangesById.get(oracleFactId(privAnn))!,
      gPeer.exchangesById.get(oracleFactId(probeAnn))!,
      cPeer,
    ),
    false,
  )
  // Pre-existing id read by owner before any write and later echoed by an owner write is not a create-mint.
  const preRead = ownerEx({
    exchangeId: 'owner_pre_read',
    seq: 1,
    method: 'GET',
    path: '/api/catalog',
    status: 200,
    responseJson: { id: 'cat_900' },
  })
  const echoWrite = ownerEx({
    exchangeId: 'owner_echo_write',
    seq: 3,
    method: 'POST',
    path: '/api/catalog/sync',
    requestBody: { refresh: true },
    status: 200,
    responseJson: { id: 'sync_2', itemId: 'cat_900' },
  })
  const catPage = '<main><p>cat_900</p></main>'
  const privCat = ownerEx({
    exchangeId: 'priv_cat',
    seq: 10,
    method: 'GET',
    path: '/admin/cat',
    status: 200,
    responseHeaders: html,
    responseBody: catPage,
  })
  const probeCat = ex({
    exchangeId: 'probe_cat',
    seq: 20,
    method: 'GET',
    path: '/admin/cat',
    status: 200,
    responseHeaders: html,
    responseBody: catPage,
  })
  const gPre = buildOracleFactGraph([preRead, echoWrite, privCat, probeCat])
  const cPre = ownerMintedCustody(
    gPre.exchanges,
    gPre.exchangesById.get(oracleFactId(privCat))!,
    gPre.exchangesById.get(oracleFactId(probeCat))!,
  )
  assert.equal(cPre.has('cat_900'), false)
  // 7. Short (2-char) owner-minted id reflected from a probe non-auth request header never proves markup custody.
  const shortMint = ownerEx({
    exchangeId: 'short_mint',
    seq: 2,
    method: 'POST',
    path: '/api/items',
    requestBody: { name: 'x' },
    status: 201,
    responseJson: { id: '42', name: 'x' },
  })
  const shortPage = '<main><span>42</span></main>'
  const privShort = ownerEx({
    exchangeId: 'priv_short',
    seq: 10,
    method: 'GET',
    path: '/admin/short',
    requestHeaders: { ...OWNER_HDR, 'x-filter': '42' },
    status: 200,
    responseHeaders: html,
    responseBody: shortPage,
  })
  const probeShort = ex({
    exchangeId: 'probe_short',
    seq: 20,
    method: 'GET',
    path: '/admin/short',
    requestHeaders: { ...MEMBER_HDR, 'x-filter': '42' },
    status: 200,
    responseHeaders: html,
    responseBody: shortPage,
  })
  const gShort = buildOracleFactGraph([shortMint, privShort, probeShort])
  const cShort = ownerMintedCustody(
    gShort.exchanges,
    gShort.exchangesById.get(oracleFactId(privShort))!,
    gShort.exchangesById.get(oracleFactId(probeShort))!,
  )
  assert.equal(cShort.has('42'), false)
  assert.equal(
    readBflaStatesMatch(
      gShort.exchangesById.get(oracleFactId(privShort))!,
      gShort.exchangesById.get(oracleFactId(probeShort))!,
      cShort,
    ),
    false,
  )
})

test('@kernel r305-review4 c68-h2 FP: POST-search array list mints never prove markup custody', () => {
  // Read-over-POST search returning an array of pre-existing items never mints markup custody.
  const html = { 'content-type': 'text/html' }
  const postSearch = ownerEx({
    exchangeId: 'post_search',
    seq: 2,
    method: 'POST',
    path: '/api/catalog/search',
    requestBody: { q: 'all' },
    status: 200,
    responseJson: { items: [{ id: 'cat_arr_1', name: 'shared' }] },
  })
  const arrPage = '<main><p>cat_arr_1</p></main>'
  const privArr = ownerEx({
    exchangeId: 'priv_arr',
    seq: 10,
    method: 'GET',
    path: '/admin/catalog',
    status: 200,
    responseHeaders: html,
    responseBody: arrPage,
  })
  const probeArr = ex({
    exchangeId: 'probe_arr',
    seq: 20,
    method: 'GET',
    path: '/admin/catalog',
    status: 200,
    responseHeaders: html,
    responseBody: arrPage,
  })
  const gArr = buildOracleFactGraph([postSearch, privArr, probeArr])
  const cArr = ownerMintedCustody(
    gArr.exchanges,
    gArr.exchangesById.get(oracleFactId(privArr))!,
    gArr.exchangesById.get(oracleFactId(probeArr))!,
  )
  assert.equal(cArr.has('cat_arr_1'), false)
})

test('@kernel r305-review5 c68-h2/h3 FP: static slug/key HTML boilerplate, cross-tenant/opaque peer-seen custody, and duplicate-key 204 readbacks all reject', () => {
  // 2. Non-primary key/slug metadata fields on an owner write never launder an empty/boilerplate HTML page into custody.
  const html = { 'content-type': 'text/html' }
  const prefCreate = ownerEx({
    exchangeId: 'pref_create',
    seq: 2,
    method: 'POST',
    path: '/api/preferences',
    requestBody: { theme: 'dark' },
    status: 201,
    responseJson: {
      id: 'pref_101',
      key: 'default',
      locale: { key: 'en' },
      plan: { slug: 'starter' },
    },
  })
  const shellPage = '<html lang="en"><body><p>starter</p><span>default</span></body></html>'
  const privShell = ownerEx({
    exchangeId: 'priv_shell',
    seq: 10,
    method: 'GET',
    path: '/admin/portal',
    status: 200,
    responseHeaders: html,
    responseBody: shellPage,
  })
  const probeShell = ex({
    exchangeId: 'probe_shell',
    seq: 20,
    method: 'GET',
    path: '/admin/portal',
    status: 200,
    responseHeaders: html,
    responseBody: shellPage,
  })
  const gShell = buildOracleFactGraph([prefCreate, privShell, probeShell])
  const cShell = ownerMintedCustody(
    gShell.exchanges,
    gShell.exchangesById.get(oracleFactId(privShell))!,
    gShell.exchangesById.get(oracleFactId(probeShell))!,
  )
  assert.equal(cShell.has('en'), false)
  assert.equal(cShell.has('starter'), false)
  assert.equal(cShell.has('default'), false)
  assert.equal(
    readBflaStatesMatch(
      gShell.exchangesById.get(oracleFactId(privShell))!,
      gShell.exchangesById.get(oracleFactId(probeShell))!,
      cShell,
    ),
    false,
  )
  // 3. Cross-tenant and opaque-role seen values never remain in ownerMintedCustody.
  const sharedCreate = ownerEx({
    exchangeId: 'shared_create',
    seq: 2,
    method: 'POST',
    path: '/api/templates',
    requestBody: { title: 'Shared' },
    status: 201,
    responseJson: { id: 'tpl_991' },
  })
  const foreignSeen = ex({
    exchangeId: 'foreign_seen',
    seq: 6,
    actorPersona: 'org-b:owner',
    actorTenant: 'org-b',
    actorRole: 'owner',
    requestHeaders: { cookie: 'sid=c68w2-orgb-owner' },
    method: 'GET',
    path: '/api/templates',
    status: 200,
    responseJson: { items: [{ id: 'tpl_991' }] },
  })
  const tplPage = '<main><p>tpl_991</p></main>'
  const privTpl = ownerEx({
    exchangeId: 'priv_tpl',
    seq: 10,
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: tplPage,
  })
  const probeTpl = ex({
    exchangeId: 'probe_tpl',
    seq: 20,
    actorRole: 'contractor',
    method: 'GET',
    path: '/admin/templates',
    status: 200,
    responseHeaders: html,
    responseBody: tplPage,
  })
  const gForeign = buildOracleFactGraph([sharedCreate, foreignSeen, privTpl, probeTpl])
  assert.equal(
    ownerMintedCustody(
      gForeign.exchanges,
      gForeign.exchangesById.get(oracleFactId(privTpl))!,
      gForeign.exchangesById.get(oracleFactId(probeTpl))!,
    ).has('tpl_991'),
    false,
  )
  const viewerSeen = ex({
    exchangeId: 'viewer_seen',
    seq: 6,
    actorPersona: 'org-a:viewer',
    actorRole: 'viewer',
    requestHeaders: { cookie: 'sid=c68w2-viewer' },
    method: 'GET',
    path: '/api/templates',
    status: 200,
    responseJson: { items: [{ id: 'tpl_991' }] },
  })
  const gOpaque = buildOracleFactGraph([sharedCreate, viewerSeen, privTpl, probeTpl])
  assert.equal(
    ownerMintedCustody(
      gOpaque.exchanges,
      gOpaque.exchangesById.get(oracleFactId(privTpl))!,
      gOpaque.exchangesById.get(oracleFactId(probeTpl))!,
    ).has('tpl_991'),
    false,
  )
  // 4. H3: duplicate-key JSON wire body on a 204 bracketing read fails closed via EvidenceView seal.
  const dupH3 = h3Input({ delta: 'none' })
  const sibPath = `/api/project/${W_ENTITY}`
  rejects(
    {
      ...dupH3,
      transcript: [
        ownerEx({
          exchangeId: 'owner_pre',
          seq: 5,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseBody: `{"id":"${W_ENTITY}","name":"old","name":"old2"}`,
          responseJson: { id: W_ENTITY, name: 'old2' },
        }),
        ownerEx({
          exchangeId: 'owner_post',
          seq: 15,
          method: 'GET',
          path: sibPath,
          status: 200,
          responseJson: { id: W_ENTITY, name: 'ops' },
        }),
        ...dupH3.transcript!,
      ],
    },
    'sibling_owner_not_ok',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// Host resolver
// ---------------------------------------------------------------------------------------------------------------
const rec = (e: IntraTenantRbacExchange): RecordedRequestExchange => ({
  exchangeId: e.exchangeId,
  origin: e.origin,
  method: e.method,
  pathAndQuery: e.path,
  persona: e.actorPersona ?? undefined,
  ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
  status: e.status,
  responseJson: e.responseJson,
  timestampMs: e.seq ?? 0,
})

test('c68-h2 resolver (retired parent gate): a parent-route denial resolves no read premise for the child read', () => {
  const k = gateInput()
  const byId = new Map(k.transcript!.map(e => [e.exchangeId, e]))
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: PARENT,
    tenant: 'org-a',
    ownerExchange: rec(byId.get('own_parent')!),
    memberExchange: rec(byId.get('member_w')!),
    memberAliveExchange: null,
    memberCustody: [],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
  const probe = k.probeExchange
  const out = resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: probe.path }),
    allExchanges: [
      ...k.transcript!.filter(e => !['own_parent', 'member_w'].includes(e.exchangeId)),
      probe,
    ],
    witnesses: [witness],
    roleOf: (p: string | null | undefined) =>
      p === 'org-a:owner'
        ? { role: 'owner', roleRank: 1, tenant: 'org-a' }
        : { role: 'member', roleRank: 0, tenant: 'org-a' },
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'org-a',
  })
  // A parent-route denial is no same-handler framing witness of the child read: no premise, no wire probes.
  assert.equal(out.premise, null)
  assert.equal(out.unresolved, 'read_premise_no_same_handler_denial')
  assert.deepEqual(out.injectedExchanges, [])
})

test('c68-h3 resolver: a hard wire-403 witness leads a fresher 401 one (then the freshest window)', () => {
  const SIB = '/api/projects/prj_8f3a2c91'
  const hdr = { 'content-type': 'application/json' }
  const r = (id: string, persona: string, ts: number, o: Partial<RecordedRequestExchange>) =>
    ({
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: SIB,
      persona,
      status: 200,
      responseHeaders: hdr,
      responseJson: { name: 'p' },
      timestampMs: ts,
      ...o,
    }) satisfies RecordedRequestExchange
  const witness = (tag: string, ts: number, status: number): LiveDynamicDenialWitness => ({
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: SIB,
    tenant: 'org-a',
    ownerExchange: r(`${tag}-owner`, 'owner', ts, {}),
    memberExchange: r(`${tag}-member`, 'member', ts + 2, {
      status,
      responseJson: { error: 'denied' },
    }),
    memberAliveExchange: r(`${tag}-alive`, 'member', ts + 3, {
      pathAndQuery: '/api/me',
      responseJson: { userId: 'u_member_7' },
    }),
    memberCustody: ['u_member_7'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  })
  const probe: IntraTenantRbacExchange = {
    exchangeId: 'probe',
    origin: ORIGIN,
    method: 'POST',
    path: `${SIB}/archive`,
    requestHeaders: hdr,
    requestBody: '{}',
    status: 200,
    responseJson: { ok: true },
    actorPersona: 'member',
    actorTenant: 'org-a',
    actorRole: 'member',
  }
  for (const ws of [
    [witness('hard', 10, 403), witness('fresh401', 30, 401)],
    [witness('fresh401', 30, 401), witness('hard', 10, 403)],
  ]) {
    const out = resolveLiveDynamicRolePremise({
      probe,
      probeReq: decodeProtocolRequest({
        origin: ORIGIN,
        method: probe.method,
        path: probe.path,
        headers: hdr,
        body: probe.requestBody,
      }),
      allExchanges: [probe],
      witnesses: ws,
      roleOf: p =>
        p === 'owner'
          ? { role: 'owner', roleRank: 3, tenant: 'org-a' }
          : p === 'member'
            ? { role: 'member', roleRank: 1, tenant: 'org-a' }
            : undefined,
      probeRank: 1,
      sameOriginExchanges: noSameOriginHops,
      tenant: 'org-a',
    })
    assert.equal(
      out.premise?.kind === 'dynamic_sibling_denial' && out.premise.ownerSibId,
      'hard-owner',
    )
  }
})
