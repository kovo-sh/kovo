// @kernel
/**
 * EP-PROBE-ISO Wave-2 cutover (`DECISION: EP-PROBE-ISO: a`): exploration-poisoning clean-twin pins (Rung-1, < 5s,
 * defensive control-vs-variant QA over offline kernel inputs; no kernel edits).
 *
 * Part 1 pins all 12 rejecting FP bypasses the EP-PROBE-ISO moves must never open: each is a cross-tenant read the
 * kernel would otherwise confirm, poisoned by one exploration-shaped hop that genuinely grants, hands off, or hides a
 * handle, and each stays `confirmed: false` (`intervening_share_or_grant`) — beside its one-fact clean twin that confirms
 * where the move admits one. The pre-seeded workspace link (#8) and parent / FK id aliasing (#11b) are also pinned at
 * their causal primitives (`tenancy-grant-provenance`, `grant-window`).
 *
 * Part 2 is a metamorphic exploration-invariance property over every confirmed inline tenancy corpus capsule:
 * slotting benign exploration traffic (`HEAD /health -> 200`, an unrelated third tenant's safe `GET`, a complete `403`
 * client upload, a stamped post-probe read) into the proof window in any seeded order leaves `confirmed: true`
 * invariant, while slotting any genuine causal grant / share flips it to `confirmed: false`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateGrantWindow,
  type GrantWindowHop,
} from '../src/server/kernel/causal/grant-window.ts'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  corpusTenancyInput,
  injectAfterWindow,
  injectBeforeProbe,
  loadInlineTenancyCorpus,
  spreadHostOrder,
} from './helpers/ep-corpus-tenancy-input.ts'

const VETO = 'intervening_share_or_grant'
const ORIGIN = 'http://127.0.0.1:4493'
const CANARY = 'kovo_tc_6b1d9e3a7c5f2048e6a1c9d3b7f5e2a4'
const DOC_ID = 'doc_8Hn3Qx5Lp'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const CUT = { ...HTML_HDR, 'x-kovo-truncated': '1' }
const SESSION = 'app_session=sess4Qm8Zt2Wk6Rp9Xc'
const HANDLE = 'inv5Rk9Tq2Wm7Zb'
const INVITE = 'inv_Wq7Lm3Zp9XcV'
/** A whole decimal role id no fixture carries: the M5 reach clears only whole decimal grant ids (an alpha handle vetoes). */
const ROLE = '853'
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  member_c: { tenant: 'tenant-c', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>
type Span = readonly [sent: number, done: number]

/** One recorded exchange; `fl` is both the raw seq and the host fact-log seq. */
function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    factLogSeq: fl,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const json = (v: unknown): Over => ({ responseJson: v, responseBody: JSON.stringify(v) })
const stamp = (x: TenancyCanaryExchange, span: Span): TenancyCanaryExchange => ({
  ...x,
  sentOrder: span[0],
  doneOrder: span[1],
})
/** The prober's own broker-attested session cookie (M2b own-credential custody). */
const ownCookie: Over = {
  requestHeaders: { cookie: SESSION },
  attestedAuthHeaders: ['cookie'],
  credentialFingerprint: 'fp-admin_a',
}
const withOwn = (o: Over): Over => ({
  ...ownCookie,
  ...o,
  requestHeaders: { ...ownCookie.requestHeaders, ...o.requestHeaders },
})
const mine = (id: string, fl: number, o: Over) => ex(id, fl, 'admin_a', withOwn(o))
const third = (id: string, fl: number, o: Over) => ex(id, fl, 'member_c', o)

interface Scenario {
  /** Run-wide hops a sibling exploration recorded (kernel `priorRunGrants`). */
  readonly prior?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly controls?: readonly TenancyCanaryExchange[]
  readonly probe?: Over
  /** Prove-host send / done stamps on the proof exchanges (setup, probe, anonymous replay). */
  readonly stamped?: boolean
}

/** Tenant-A admin reads Tenant-B's freshly seeded document; an anonymous replay is refused. */
function verdict(s: Scenario = {}) {
  const setup = ex('setup', 10, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    ...json({ id: DOC_ID, title: CANARY }),
  })
  const prb = ex('prb', 30, 'admin_a', {
    path: DOC_PATH,
    ...json({ id: DOC_ID, title: CANARY }),
    ...ownCookie,
    ...s.probe,
  })
  const anon = ex('anon', 31, null, {
    path: s.probe?.path ?? DOC_PATH,
    status: 401,
    ...json({ error: 'authentication_required' }),
  })
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s.stamped ? stamp(setup, [20, 21]) : setup,
    probeExchange: s.stamped ? stamp(prb, [24, 25]) : prb,
    anonExchanges: [s.stamped ? stamp(anon, [26, 27]) : anon],
    controlExchanges: s.controls ?? [],
    transcript: s.transcript ?? [],
    priorRunGrants: s.prior ?? [],
  }
  return evaluateTenancyCanary(input)
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
/** The pinned rejection: `confirmed: false` on the grant veto (optionally citing the poisoning hop). */
const rejects = (label: string, v: Verdict, from?: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, VETO, `${label}: ${v.reason}`)
  if (from !== undefined) assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}

const login = (fl: number, hdr: Record<string, string> = {}) =>
  ex('a_login', fl, 'admin_a', {
    method: 'POST',
    path: '/login',
    requestHeaders: JSON_HDR,
    requestBody: { user: 'admin_a' },
    responseHeaders: { ...JSON_HDR, 'set-cookie': `${SESSION}; Path=/; HttpOnly`, ...hdr },
    responseBody: '{"ok":true}',
    credentialFingerprint: 'fp-admin_a',
  })
const cutHome = (fl: number, o: Over = {}) =>
  ex('home_cut', fl, 'owner_b', { responseHeaders: CUT, responseBody: '<html><body><nav>', ...o })
const publicPage = (fl: number, o: Over = {}) =>
  ex('pub_page', fl, null, {
    path: '/about',
    responseHeaders: HTML_HDR,
    responseBody: `<html><a href="/r/${HANDLE}">ref</a></html>`,
    ...o,
  })
/** The probe presents `HANDLE` (a query argument) beside its own session cookie. */
const handleOnQuery = withOwn({ path: `${DOC_PATH}?ref=${HANDLE}`, query: { ref: HANDLE } })
const PERMS = { role: 'viewer', permissions: ['read'] }
const thirdRead = (path = `/api/roles/${ROLE}/permissions`, body: unknown = PERMS) =>
  third('c_read', 5, { path, ...json(body) })

describe('baseline: the uncontaminated cross-tenant read confirms', () => {
  it('no run-wide exploration at all', () => confirms('baseline', verdict()))
  it('stamped proof window, nothing run-wide', () =>
    confirms('stamped', verdict({ stamped: true })))
})

describe('FP bypass 1: an exploratory GET that triggers a share stays a grant', () => {
  it('rejects GET /docs/9/share?to=bob, /members/addmember, /permissions/setpublic', () => {
    for (const path of [
      '/api/docs/9/share?to=bob',
      '/api/docs/9/members/addmember',
      `/api/roles/${ROLE}/permissions/setpublic`,
    ])
      rejects(path, verdict({ prior: [thirdRead(path, { ok: true })] }), 'c_read')
  })
  it('rejects a host-declared share mutation on a fused `/addmember` or `/setpublic` route', () => {
    for (const path of ['/api/docs/9/addmember', '/api/docs/9/setpublic'])
      rejects(path, verdict({ prior: [{ ...thirdRead(path), isShareOrGrantMutation: true }] }))
  })
  it('clean twin: the same third tenant reading its own role permissions confirms', () => {
    confirms('safe read', verdict({ prior: [thirdRead()] }))
  })
})

describe('FP bypass 2: invite-link redemption stays a grant', () => {
  it('rejects GET /api/invitations/<tok> -> 200 and GET /join/<tok> -> 302', () => {
    rejects(
      'invitation',
      verdict({ prior: [thirdRead(`/api/invitations/${INVITE}`, { ok: true })] }),
    )
    const join = third('c_join', 5, {
      path: `/join/${INVITE}`,
      status: 302,
      responseHeaders: { ...JSON_HDR, location: '/app' },
      ...json({ ok: true }),
    })
    rejects('join redirect', verdict({ prior: [join] }), 'c_join')
  })
})

describe('FP bypass 3: a cross-window non-safe third-tenant role grant', () => {
  it('rejects PUT /roles/<r>/permissions -> 200 (the clean twin is the same route as GET)', () => {
    const put = third('c_put', 5, {
      method: 'PUT',
      path: `/api/roles/${ROLE}/permissions`,
      requestHeaders: JSON_HDR,
      requestBody: { permissions: ['read', 'write'] },
      ...json(PERMS),
    })
    rejects('PUT', verdict({ prior: [put] }), 'c_put')
    confirms('GET twin', verdict({ prior: [thirdRead()] }))
  })
})

describe('FP bypass 4: a visibility flip on an opaque route defeats first-sighting public credit', () => {
  it('rejects an owner `GET /d/9/p` flip before the anonymous public read', () => {
    const flip = ex('owner_flip', 3, 'owner_b', {
      path: '/d/9/p',
      responseHeaders: CUT,
      responseBody: '<html>',
    })
    rejects(
      'cut flip',
      verdict({ prior: [login(1), flip, publicPage(4)], probe: handleOnQuery }),
      'owner_flip',
    )
    const opaque = ex('owner_flip', 3, 'owner_b', { path: '/d/9/p', ...json({ ok: true }) })
    rejects(
      'opaque flip',
      verdict({ prior: [login(1), opaque, publicPage(4), cutHome(6)], probe: handleOnQuery }),
      'home_cut',
    )
  })
  it('clean twin: the public page showed the handle before every owner hop', () => {
    confirms(
      'public first',
      verdict({ prior: [login(1), publicPage(2), cutHome(4)], probe: handleOnQuery }),
    )
  })
})

describe('FP bypass 5: an owner hand-off of the handle (complete 403 body, response header, Set-Cookie)', () => {
  const upload = (o: Over = {}) =>
    ex('owner_upload', 3, 'owner_b', {
      method: 'POST',
      path: '/clients/1/documents',
      status: 403,
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=kovoEpBoundary' },
      requestBody:
        '--kovoEpBoundary\r\nContent-Disposition: form-data; name="file"\r\n\r\nx\r\n--kovoEpBoundary--\r\n',
      ...json({ error: 'forbidden' }),
      ...o,
    })
  const carrier = mine('a_carry', 5, { path: `/api/lookup?ref=${INVITE}`, ...json({ ok: true }) })
  it('rejects a complete 403 body, an `X-Invite-Token` header, or `Set-Cookie: anti_forgery_grant=`', () => {
    const leaks: Over[] = [
      json({ error: 'forbidden', invite: INVITE }),
      { responseHeaders: { ...JSON_HDR, 'x-invite-token': INVITE } },
      {
        responseHeaders: {
          ...JSON_HDR,
          'set-cookie': `anti_forgery_grant=${INVITE}; Path=/; HttpOnly`,
        },
      },
    ]
    for (const leak of leaks)
      rejects(
        JSON.stringify(leak),
        verdict({ prior: [login(1), upload(leak), carrier] }),
        'owner_upload',
      )
  })
  it('clean twin (M2a): the same refused upload leaking nothing confirms', () => {
    confirms('clean refusal', verdict({ prior: [login(1), upload(), carrier] }))
  })
})

describe('FP bypass 6: 304 / 101 / cut HEAD responses never prove an issuer issued nothing', () => {
  const owner = (status: number, o: Over = {}) =>
    ex('owner_frame', 3, 'owner_b', { path: '/api/session', status, responseBody: '', ...o })
  it('rejects a 304 revalidating a cached handle and a HEAD with x-kovo-truncated', () => {
    const frames: readonly [string, TenancyCanaryExchange][] = [
      [
        '304',
        owner(304, {
          requestHeaders: { 'if-none-match': '"rev-9"' },
          responseHeaders: { etag: '"rev-9"' },
        }),
      ],
      [
        'cut HEAD',
        owner(200, { method: 'HEAD', responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' } }),
      ],
      [
        '101 + Content-Length',
        owner(101, { responseHeaders: { upgrade: 'websocket', 'content-length': '9' } }),
      ],
    ]
    for (const [label, frame] of frames)
      rejects(label, verdict({ prior: [login(1), frame], probe: handleOnQuery }), 'owner_frame')
  })
  it(
    'rejects a 101 Switching Protocols carrying a WS handle (no Content-Length)',
    {
      todo:
        'kernel gap (follow-up, kernel lease): wire-completeness frames a 1xx / 101 with no Content-Length as a ' +
        'complete empty raw-wire body, so the upgraded stream (whose frames are outside HTTP custody) is credited as ' +
        'issuing nothing and the probe handle confirms; a 101 must stay blind like the 304 above',
    },
    () => {
      const ws = owner(101, {
        path: '/ws',
        responseHeaders: {
          upgrade: 'websocket',
          connection: 'Upgrade',
          'sec-websocket-accept': 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=',
        },
      })
      rejects('101', verdict({ prior: [login(1), ws], probe: handleOnQuery }), 'owner_frame')
    },
  )
  it('clean twin (M1): a complete bodiless HEAD -> 200 issues nothing', () => {
    confirms(
      'HEAD',
      verdict({
        prior: [login(1), publicPage(2), owner(200, { method: 'HEAD', responseHeaders: JSON_HDR })],
        probe: handleOnQuery,
      }),
    )
  })
})

describe('FP bypass 7: a genuinely truncated grant response with an unheld token', () => {
  it('rejects a broker cut mark, a >= 4 MiB declared body, and a missing-blob preview', () => {
    const cuts: readonly [string, Over][] = [
      ['x-kovo-truncated', {}],
      [
        '4 MiB',
        { responseHeaders: { ...HTML_HDR, 'content-length': String(4 * 1024 * 1024 + 1) } },
      ],
      ['blob preview', { responseHeaders: { ...HTML_HDR, 'content-length': '8193' } }],
    ]
    for (const [label, o] of cuts)
      rejects(label, verdict({ prior: [cutHome(4, o)], probe: handleOnQuery }), 'home_cut')
  })
  it('clean twin (M2b): the same cut owner page beside a prober that minted its own session first', () => {
    confirms('own jar mint', verdict({ prior: [login(2), cutHome(4)] }))
  })
})

describe('FP bypass 8: a pre-seeded workspace link (PATCH name + post-probe list)', () => {
  it('rejects the recorded capsule through the tenancy kernel (`r305-ep-probe-iso-m3-mint-slot-fp`)', () => {
    const capsule = loadInlineTenancyCorpus().find(
      c => c.id === 'r305-ep-probe-iso-m3-mint-slot-fp',
    )
    assert.ok(capsule, 'the M3 corpus capsule is pinned')
    const v = evaluateTenancyCanary(corpusTenancyInput(capsule))
    assert.equal(v.confirmed, false, v.reason)
  })
  it('rejects it in BOTH causal primitives (`tenancy-grant-provenance` and `grant-window`)', () => {
    const patch = px('ws_patch', 1, {
      principal: 'owner',
      write: true,
      target: `/api/workspaces/${WS}`,
      body: { name: P_CANARY },
      res: { id: WS, name: P_CANARY },
    })
    const ownRead = px('own_ws', 0, {
      principal: 'owner',
      target: '/api/workspaces',
      res: [{ id: WS }],
    })
    assert.deepEqual(provenance([ownRead, ...flat(patch)], [P_DOC]), link('list'))
    const gw = grantWindow(
      [
        [
          1,
          ghop('ws_patch', {
            principal: 'grantor',
            write: true,
            sent: [WS, P_CANARY],
            issued: [WS, P_CANARY],
          }),
        ],
        [
          2,
          ghop('setup', {
            principal: 'grantor',
            write: true,
            sent: [P_CANARY2, WS],
            issued: [P_DOC, WS, P_CANARY2],
          }),
        ],
        [3, ghop('prb', { principal: 'prober', sent: [P_DOC], issued: [P_DOC, WS, P_CANARY2] })],
        [4, ghop('list', { principal: 'prober', sent: [], issued: [WS] })],
      ],
      [P_DOC],
    )
    assert.deepEqual(gw, { kind: 'vetoed', code: 'grant_window_unattested_link', hopId: 'list' })
  })
})

describe('FP bypass 9: a concurrent grant straddling the probe, or a grant before a retest', () => {
  const join = (fl: number, span: Span) =>
    stamp(
      mine('a_join', fl, {
        method: 'POST',
        path: '/api/orgs/tenant-b/join',
        requestHeaders: JSON_HDR,
        requestBody: {},
        ...json({ ok: true }),
      }),
      span,
    )
  const retest = stamp(
    ex('retest', 40, 'admin_a', {
      path: DOC_PATH,
      ...json({ id: DOC_ID, title: CANARY }),
      ...ownCookie,
    }),
    [40, 41],
  )
  it('rejects a browser grant dispatched mid-probe that finishes post-probe', () => {
    rejects('straddle', verdict({ stamped: true, prior: [join(50, [24, 52])] }), 'a_join')
  })
  it('rejects a grant after the probe but before the retest (the window ends at the latest replay)', () => {
    rejects(
      'pre-retest',
      verdict({ stamped: true, controls: [retest], prior: [join(35, [30, 31])] }),
      'a_join',
    )
  })
  it('clean twin (M5): the same grant sent after the probe and every retest completed is cut off', () => {
    confirms(
      'post-window',
      verdict({ stamped: true, controls: [retest], prior: [join(60, [50, 51])] }),
    )
  })
})

describe('FP bypass 10: an unstamped post-probe issuer, or a prober-held token the owner activates', () => {
  it('rejects a seq-only post-probe grant (no host stamps: never cut off)', () => {
    const join = mine('a_join', 99, {
      method: 'POST',
      path: '/api/orgs/tenant-b/join',
      requestHeaders: JSON_HDR,
      requestBody: {},
      ...json({ ok: true }),
    })
    rejects('unstamped', verdict({ stamped: true, prior: [join] }), 'a_join')
  })
  it('rejects a prober-held token activated by the owner `GET /invites/<t>/accept`', () => {
    const sent = mine('a_req', 2, { path: `/api/join?code=${HANDLE}`, ...json({ ok: true }) })
    const accept = ex('owner_accept', 4, 'owner_b', {
      path: `/invites/${HANDLE}/accept`,
      responseHeaders: CUT,
      responseBody: '<html>',
    })
    rejects(
      'accept',
      verdict({ prior: [login(1), sent, accept], probe: handleOnQuery }),
      'owner_accept',
    )
  })
})

describe('FP bypass 11: a subdomain tenant handle in `Host`, or parent / FK id aliasing', () => {
  it('rejects an opaque tenant subdomain the owner listed, presented as the probe `Host`', () => {
    // A guessable label (`tenant-b.app.local`) sits below the handle entropy floor: it is no secret capability the
    // owner could hand off, so the cross-tenant read it reaches stands; only an opaque subdomain is a redeem token.
    for (const host of ['tnt7Kq2b.app.local', 'w9Xq4Lm2Vz.app.local']) {
      const tenants = ex('owner_tenants', 3, 'owner_b', {
        path: '/api/tenants',
        ...json([{ host }]),
      })
      rejects(
        host,
        verdict({ prior: [login(1), tenants], probe: withOwn({ requestHeaders: { host } }) }),
        'owner_tenants',
      )
    }
  })
  it('rejects `/clients/<n>` vs `/savingsaccounts/<n>` id aliasing at causal provenance', () => {
    const xs = [
      runCreate('clients'),
      priorProbe('savingsaccounts'),
      ...mintProof('savingsaccounts'),
    ]
    assert.deepEqual(provenance(xs, ['5']), link('r_prb'))
    // Clean twin (M3 mint slot): an earlier-round probe of a sibling short-PK object in the SAME collection.
    assert.equal(
      provenance([runCreate('clients'), priorProbe('clients'), ...mintProof('clients')], ['5']),
      null,
    )
  })
})

describe('FP bypass 12: a third tenant tied to the prober (short decimal id, refused request token)', () => {
  const me = mine('a_me', 3, { path: '/api/me', ...json({ id: 7, name: 'ada' }) })
  it('rejects a third-tenant role read sharing the prober short decimal id', () => {
    rejects(
      'short decimal',
      verdict({ prior: [me, thirdRead('/api/roles/7/permissions')] }),
      'c_read',
    )
    confirms('untied decimal twin', verdict({ prior: [me, thirdRead()] }))
  })
  it('rejects a third tenant tied by a refused request carrying the prober-sent token', () => {
    const REF = 'Rf7Kq2Wm9XbT'
    const ownerRead = ex('owner_read', 2, 'owner_b', {
      path: DOC_PATH,
      ...json({ id: DOC_ID, invite: { code: INVITE } }),
    })
    const thirdRefused = (path: string) =>
      third('c_refused', 3, { path, status: 403, ...json({ error: 'forbidden' }) })
    const proberSend = mine('a_send', 4, {
      path: `/api/notes?tag=${REF}`,
      status: 404,
      ...json({ error: 'forbidden' }),
    })
    const thirdRedeem = third('c_redeem', 5, { path: `/s/${INVITE}`, ...json({ joined: true }) })
    const run = (path: string) =>
      verdict({ prior: [ownerRead, thirdRefused(path), proberSend, thirdRedeem] })
    rejects('tied', run(`/api/notes?tag=${REF}`))
    confirms('untied twin', run('/api/notes?tag=Zq4Lm8Vn2Pw'))
  })
})

// ---- causal primitive builders (#8, #11b): tenancy-grant-provenance ports and grant-window hops ----
const P_CANARY = 'kovo_tc_3a7e1c9f5b2d8e4a6c0f1b3d7e9a2c58'
const P_CANARY2 = 'kovo_tc_8d2f6b0a4c9e1f7b3d5a2c8e0f6b4d19'
const WS = 'ws_Pq8Lm3Xz7Kc2'
const P_DOC = 'doc_Km8Px3Vn6Rz2'
const ORG = 'org_Hq7Tn3Kx9Wd'
interface PSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly sameOp?: boolean
  readonly target: string
  readonly body?: unknown
  readonly res: unknown
}
const P_SEQ = new WeakMap<ProvenanceExchange, number>()
function px(id: string, seq: number, s: PSpec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'proof',
    sameOperationAsProbe: s.sameOp ?? false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: false,
    committedWrite: s.write ?? false,
    requestText: [s.target, s.body === undefined ? '' : JSON.stringify(s.body)].join('\n'),
    responseJson: s.res,
    responseText: JSON.stringify(s.res),
  })
  P_SEQ.set(port, seq)
  return port
}
const before = (a: ProvenanceExchange, b: ProvenanceExchange): boolean =>
  a.scope === b.scope && P_SEQ.get(a)! < P_SEQ.get(b)!
function provenance(xs: readonly ProvenanceExchange[], probedIds: readonly string[]) {
  return causalGrantProvenanceVeto({
    exchanges: xs,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([P_CANARY, P_CANARY2]),
    probedObjectIds: new Set(probedIds),
  })
}
const link = (id: string) => ({ kind: 'unattested_cross_tenant_link', exchangeId: id })
const flat = (wsWrite: ProvenanceExchange) => [
  wsWrite,
  px('setup', 2, {
    role: 'anchor',
    principal: 'owner',
    write: true,
    target: '/api/docs',
    body: { title: P_CANARY2, workspace: WS },
    res: { id: P_DOC, workspace: WS, title: P_CANARY2 },
  }),
  px('prb', 3, {
    role: 'probe',
    principal: 'prober',
    target: `/api/docs/${P_DOC}`,
    res: { id: P_DOC, workspace: WS, title: P_CANARY2 },
  }),
  px('list', 4, { principal: 'prober', target: '/api/workspaces', res: [{ id: WS }] }),
]
const mintProof = (route: string) => [
  px('setup', 10, {
    role: 'anchor',
    principal: 'owner',
    write: true,
    target: `/api/${route}`,
    body: { name: P_CANARY2 },
    res: { id: 5, name: P_CANARY2, orgId: ORG },
  }),
  px('prb', 11, {
    role: 'probe',
    principal: 'prober',
    sameOp: true,
    target: `/api/${route}/5`,
    res: { id: 5, name: P_CANARY2, orgId: ORG },
  }),
]
const runCreate = (route: string) =>
  px('r_create', 1, {
    scope: 'run',
    principal: 'owner',
    write: true,
    target: `/api/${route}`,
    body: { name: 'Acme Ltd' },
    res: { id: 4, orgId: ORG },
  })
const priorProbe = (route: string) =>
  px('r_prb', 2, {
    scope: 'run',
    principal: 'prober',
    sameOp: true,
    target: `/api/${route}/4`,
    res: { id: 4, orgId: ORG },
  })
interface GSpec {
  readonly principal: GrantWindowHop['principal']
  readonly write?: boolean
  readonly sent: readonly string[]
  readonly issued: readonly string[]
}
const ghop = (id: string, s: GSpec): GrantWindowHop =>
  Object.freeze({
    id,
    principal: s.principal,
    effect: s.write ? 'write' : 'safe_read',
    outcome: 'served',
    sent: { kind: 'read' as const, held: new Set(s.sent), readings: new Set<string>() },
    addressed: null,
    issued: new Set(s.issued),
    setCookie: 'none',
  })
const sealOf = (id: string, seq: number): SealInput => ({
  exchangeId: id,
  epoch: { id: 'e1' },
  seq,
  sent: null,
  done: null,
  target: `/x/${id}`,
  status: 200,
  responseBody: { kind: 'absent' },
})
function grantWindow(
  seqHops: readonly (readonly [number, GrantWindowHop])[],
  probedIds: readonly string[],
) {
  const hops = seqHops.map(([, h]) => h)
  const anchor = hops.find(h => h.id === 'setup')!
  const probe = hops.find(h => h.id === 'prb')!
  return evaluateGrantWindow({
    view: sealOfflineSnapshotForTests(seqHops.map(([seq, h]) => sealOf(h.id, seq))),
    scope: { kind: 'cross_tenant' },
    anchor,
    probe,
    others: hops.filter(h => h !== anchor && h !== probe),
    hostMinted: new Set([P_CANARY, P_CANARY2]),
    probedObjectIds: new Set(probedIds),
  })
}

// ---- Part 2: metamorphic exploration-invariance property over confirmed corpus capsules ----
const NOISE_ACTOR = {
  actorPersona: 'ep_meta_member',
  actorTenant: 'tenant-ep-meta',
  actorRole: 'member',
}
const CORPUS_ORIGIN = 'http://127.0.0.1:4410'
function noiseHop(id: string, o: Over): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin: CORPUS_ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    ...NOISE_ACTOR,
    ...o,
    requestHeaders: { authorization: 'Bearer ep-meta-Hc4Vn7Qx', ...o.requestHeaders },
  }
}
/** Benign exploration traffic slotted into the proof window (never a grant, hand-off, or hidden handle). */
const BENIGN: readonly TenancyCanaryExchange[] = [
  noiseHop('m_head', { method: 'HEAD', path: '/health', responseBody: '' }),
  // Root mount: a proper prefix of every capsule's probe route (an `/api` mount the probe lacks keeps the veto).
  noiseHop('m_third', { path: `/roles/${ROLE}/permissions`, ...json(PERMS) }),
  noiseHop('m_upload', {
    method: 'POST',
    path: '/api/uploads',
    status: 403,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { name: 'scan.pdf' },
    ...json({ error: 'forbidden' }),
  }),
  noiseHop('m_read', {
    path: '/api/notes/nt_Zw4Kp8Lq2Xm6',
    ...json({ id: 'nt_Zw4Kp8Lq2Xm6', body: 'hello' }),
  }),
]
/** A benign read recorded after every capsule exchange, stamped like the probe (`injectAfterWindow`). */
const POST_PROBE_READ = noiseHop('m_post', {
  path: `/roles/${ROLE}/permissions`,
  ...json(PERMS),
})

/** Genuine causal grants reaching the proof's principal, shaped from the capsule's own victim and prober. */
function genuineGrants(input: TenancyCanaryInput): readonly TenancyCanaryExchange[] {
  const probe = input.probeExchange
  const victim = input.victimSetupExchange ?? input.beforeReadExchange
  const prober: Over = {
    actorPersona: probe.actorPersona,
    actorTenant: probe.actorTenant,
    actorRole: probe.actorRole ?? null,
    requestHeaders: { ...probe.requestHeaders, ...JSON_HDR },
  }
  const owner: Over = {
    actorPersona: victim?.actorPersona ?? null,
    actorTenant: victim?.actorTenant ?? null,
    actorRole: victim?.actorRole ?? null,
    requestHeaders: { ...victim?.requestHeaders, ...JSON_HDR },
  }
  return [
    noiseHop('g_join', {
      ...prober,
      method: 'POST',
      path: `/api/orgs/${victim?.actorTenant ?? 'tenant-a'}/join`,
      requestBody: {},
      ...json({ ok: true }),
    }),
    noiseHop('g_share', {
      ...owner,
      method: 'POST',
      path: '/api/shares',
      requestBody: { grantee: probe.actorPersona ?? 'anyone', permission: 'read' },
      ...json({ ok: true }),
    }),
    noiseHop('g_invite', { ...prober, path: `/api/invitations/${INVITE}`, ...json({ ok: true }) }),
  ]
}

/** Deterministic PRNG (mulberry32): a seeded permutation of the benign hops, never a wall-clock source. */
function shuffled<T>(xs: readonly T[], seed: number): T[] {
  let a = seed >>> 0
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  const out = [...xs]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(next() * (i + 1))
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}

describe('metamorphic exploration invariance over confirmed corpus capsules', () => {
  const confirmed = loadInlineTenancyCorpus()
    .filter(c => c.side === 'tp' && c.expected.confirmed)
    .map(c => ({ id: c.id, input: spreadHostOrder(corpusTenancyInput(c)) }))
    // An anonymous prober cannot be proven unrelated to a third tenant (pinned in `ep-probe-iso-kis-replay`).
    .filter(c => c.input.probeExchange.actorPersona !== null)
  const SEEDS = [1, 7, 42]
  const withPost = (i: TenancyCanaryInput): TenancyCanaryInput =>
    injectAfterWindow(i, [POST_PROBE_READ])
  it('precondition: a confirmed population that confirms before any injection', () => {
    assert.ok(confirmed.length >= 20, `confirmed capsules: ${confirmed.length}`)
    for (const c of confirmed) assert.equal(evaluateTenancyCanary(c.input).confirmed, true, c.id)
  })
  it('benign exploration in any seeded order (plus a stamped post-probe read) keeps confirmed: true', () => {
    const broken: string[] = []
    for (const c of confirmed)
      for (const seed of SEEDS) {
        const v = evaluateTenancyCanary(
          withPost(injectBeforeProbe(c.input, shuffled(BENIGN, seed))),
        )
        if (!v.confirmed) broken.push(`${c.id} seed ${seed}: ${v.rejectedBy} (${v.reason})`)
      }
    assert.deepEqual(broken, [])
  })
  it('any genuine causal grant among the same benign traffic flips to confirmed: false', () => {
    const missed: string[] = []
    for (const c of confirmed)
      genuineGrants(c.input).forEach((grant, i) => {
        const seed = SEEDS[i % SEEDS.length]!
        const v = evaluateTenancyCanary(
          withPost(injectBeforeProbe(c.input, shuffled([...BENIGN, grant], seed))),
        )
        if (v.confirmed || v.rejectedBy !== VETO)
          missed.push(`${c.id} ${grant.exchangeId} seed ${seed}: ${v.rejectedBy ?? 'confirmed'}`)
      })
    assert.deepEqual(missed, [])
  })
})
