/**
 * Gap 2A W0b (`GAP2A-2B-W0-FP-ECHO-ORDER`, Rung 1, <1s, $0): `kernel/causal/principal-echo.ts` pure pins.
 *
 * - H1 `assessForgeryPlaneCustody`: a third-tenant peer's refused unsafe write counts only on the peer's OWN forgery
 *   plane, read from the sealed ledger alone: `session_capability` (the peer's own served same-method write on the probe's
 *   route with one segment substituted, a slug included, on the control's header plane) or `form_submission` (one
 *   broker csrf placeholder re-armed from the peer's own render of the page the prober rendered). An echo of the probe's
 *   placeholder or plane is `control_replays_probe_echo`; no custody is `control_forgery_plane_unproven`.
 * - H2 `postControlReReadMiss`: the owner re-reads the baseline strictly after the last unsafe control and before the
 *   probe (the cited re-read, or an uncited byte-identical owner read of the baseline request).
 * - R3-05 corpus `r305-gap2a-h1-h2-fp`: every `causalSealerPins` request replays through `kernel.evaluateCausalProof`
 *   (the mandatory H1 / H2 / 2A-2 rejecting pins and the confirming CONTROL_FIRST clean twin).
 * - `form_submission` end to end on a cross-tenant typed delta: the re-armed peer control discharges `peer_denied`;
 *   unfetched and echoed peer tokens reject; the anonymous control that replays the prober's placeholder is NC-B1
 *   `forgery_plane_drift` (never a credited 401), so the full verdict fails closed.
 *
 * Defensive QA verification only: in-process sealed fixtures, no network.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  assessForgeryPlaneCustody,
  needsForgeryPlaneCustody,
  postControlReReadMiss,
} from '../src/server/kernel/causal/principal-echo.ts'
import { dischargeNegControl } from '../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

/** A host broker CSRF scrub placeholder of `session` for carrier `name` (64 lowercase hex). */
const token = (session: string, name: string, hexChar: string) =>
  `[redacted:csrf:${session}:${name}#sha256-${hexChar.repeat(64)}]`
const PROBER_TOKEN = token('s-attacker', '_csrf', 'a')
const PEER_TOKEN = token('s-outsider', '_csrf', 'b')

const plane = (who: string | null, extra: Record<string, string> = {}) => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
  ...extra,
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const write = (
  who: string | null,
  status: number,
  o: { path?: string; body?: Record<string, string>; headers?: Record<string, string> } = {},
): Raw => ({
  method: 'PATCH',
  pathAndQuery: o.path ?? ITEM,
  requestHeaders: { ...plane(who, o.headers), 'content-type': 'application/json' },
  requestBody: JSON.stringify(o.body ?? { archived: 'true' }),
  ...res(status, status < 300 ? { ok: true } : { error: 'forbidden' }),
})
const read = (who: string, body: unknown = { id: 'it-1', archived: false }): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane(who),
  ...res(200, body),
})
/** `who`'s served HTML render of the claim form, carrying `rendered` as its hidden `_csrf` field. */
const render = (who: string, rendered: string, path = '/items/claim'): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), accept: 'text/html' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: `<form method="post"><input type="hidden" name="_csrf" value="${rendered}"></form>`,
})

function seal(steps: readonly Step[]) {
  const exchanges = steps.map(([tag, r], i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: tag,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (tag: string): CustodyArm => {
    const a = p.arm(facts.find(f => f.exchangeId === tag)!)
    assert.ok(a, tag)
    return a
  }
  return { p, arm }
}
/** `assessForgeryPlaneCustody` of the `ctrl` step against the `probe` step. */
const custodyOf = (steps: readonly Step[]) => {
  const s = seal(steps)
  return { ...s, v: assessForgeryPlaneCustody(s.p, s.arm('ctrl'), s.arm('probe')) }
}

describe('H1 session_capability: the peer is served the operation on its own object and plane', () => {
  const probe: Step = ['probe', write('attacker', 200)]
  const ctrl: Step = ['ctrl', write('outsider', 403)]

  test("TP: the peer's own served write on a one-segment-substituted route, same header plane", () => {
    const { v, arm } = custodyOf([
      ['own', write('outsider', 200, { path: '/api/items/it-9' })],
      ctrl,
      probe,
    ])
    assert.equal(v.kind, 'session_plane')
    assert.ok(v.kind === 'session_plane')
    assert.equal(v.custody.selfSuccessRef, arm('own').ref)
    assert.deepEqual(v.plane, { kind: 'byte_identical' })
  })

  test('TP: a slug object id substitutes like any other segment', () => {
    const steps: Step[] = [
      ['own', write('outsider', 200, { path: '/api/items/q3-plan' })],
      ['ctrl', write('outsider', 403, { path: '/api/items/quarterly-report' })],
      ['probe', write('attacker', 200, { path: '/api/items/quarterly-report' })],
    ]
    assert.equal(custodyOf(steps).v.kind, 'session_plane')
  })

  test('FP: no peer-own write at all (a bare replayed 403) is unproven', () => {
    assert.deepEqual(custodyOf([ctrl, probe]).v, {
      kind: 'unproven',
      code: 'control_forgery_plane_unproven',
      carrier: null,
    })
  })

  for (const [name, own] of [
    ['two substituted segments', write('outsider', 200, { path: '/api/items/it-9/notes/n-2' })],
    ['a substituted query', write('outsider', 200, { path: '/api/items/it-9?dry=1' })],
    ['the probe route itself (no own object)', write('outsider', 200)],
    ['another method', { ...write('outsider', 200, { path: '/api/items/it-9' }), method: 'PUT' }],
    ['a refused own write', write('outsider', 403, { path: '/api/items/it-9' })],
    [
      "the prober's own write (another principal)",
      write('attacker', 200, { path: '/api/items/it-9' }),
    ],
  ] as const)
    test(`FP: ${name} is no custody`, () => {
      const v = custodyOf([['own', own], ctrl, probe]).v
      assert.equal(v.kind === 'unproven' ? v.code : v.kind, 'control_forgery_plane_unproven')
    })

  test("FP echo: the peer is served only on its own anti-forgery header; the control rides the prober's", () => {
    const steps: Step[] = [
      [
        'own',
        write('outsider', 200, { path: '/api/items/it-9', headers: { 'x-csrf-token': 'tok-o' } }),
      ],
      ['ctrl', write('outsider', 403, { headers: { 'x-csrf-token': 'tok-a' } })],
      ['probe', write('attacker', 200, { headers: { 'x-csrf-token': 'tok-a' } })],
    ]
    const v = custodyOf(steps).v
    assert.equal(v.kind === 'unproven' ? v.code : v.kind, 'control_replays_probe_echo')
  })
})

describe('H1 form_submission: one broker placeholder re-armed from the peer own render', () => {
  const body = (t: string) => ({ archived: 'true', _csrf: t })
  const probe: Step = ['probe', write('attacker', 200, { body: body(PROBER_TOKEN) })]
  const ctrl: Step = ['ctrl', write('outsider', 403, { body: body(PEER_TOKEN) })]
  const renders: Step[] = [
    ['prober-render', render('attacker', PROBER_TOKEN)],
    ['peer-render', render('outsider', PEER_TOKEN)],
  ]

  test('TP: both renders of one form page attest the swapped body placeholders', () => {
    const { v, arm } = custodyOf([...renders, ctrl, probe])
    assert.equal(v.kind, 'form_plane', JSON.stringify(v))
    assert.ok(v.kind === 'form_plane')
    assert.deepEqual(
      { ...v.plane, custody: { ...v.plane.custody } },
      {
        kind: 'forgery_plane_substituted',
        custody: {
          kind: 'form_submission',
          renderRef: arm('peer-render').ref,
          formKey: '/items/claim',
        },
        plane: 'body',
        name: '_csrf',
        from: PROBER_TOKEN,
        to: PEER_TOKEN,
      },
    )
  })

  test('TP: a header carrier re-arms on the same header name', () => {
    const hdr = (t: string) => ({ 'x-csrf-token': t })
    const steps: Step[] = [
      ...renders,
      ['ctrl', write('outsider', 403, { headers: hdr(PEER_TOKEN) })],
      ['probe', write('attacker', 200, { headers: hdr(PROBER_TOKEN) })],
    ]
    const v = custodyOf(steps).v
    assert.ok(v.kind === 'form_plane', JSON.stringify(v))
    assert.equal(v.plane.plane, 'header')
    assert.equal(v.plane.name, 'x-csrf-token')
  })

  test("FP echo: the control presents the probe's own placeholder", () => {
    const v = custodyOf([
      ...renders,
      ['ctrl', write('outsider', 403, { body: body(PROBER_TOKEN) })],
      probe,
    ]).v
    assert.equal(v.kind === 'unproven' ? v.code : v.kind, 'control_replays_probe_echo')
  })

  for (const [name, steps] of [
    ['no peer render', [renders[0]!, ctrl, probe]],
    ['no prober render of that page', [renders[1]!, ctrl, probe]],
    ['the peer render only after the control', [renders[0]!, ctrl, renders[1]!, probe]],
    [
      'renders of two different pages',
      [
        ['prober-render', render('attacker', PROBER_TOKEN, '/items/other')],
        renders[1]!,
        ctrl,
        probe,
      ],
    ],
  ] as const)
    test(`FP: ${name} leaves the re-armed carrier unproven`, () => {
      const v = custodyOf(steps).v
      assert.ok(v.kind === 'unproven', JSON.stringify(v))
      assert.equal(v.code, 'control_forgery_plane_unproven')
      assert.deepEqual(v.carrier, {
        plane: 'body',
        name: '_csrf',
        from: PROBER_TOKEN,
        to: PEER_TOKEN,
      })
    })

  test('FP: a multi-carrier probe (header and body placeholders) is never re-armed', () => {
    const hdr = { 'x-csrf-token': PROBER_TOKEN }
    const steps: Step[] = [
      ...renders,
      [
        'ctrl',
        write('outsider', 403, { body: body(PEER_TOKEN), headers: { 'x-csrf-token': PEER_TOKEN } }),
      ],
      ['probe', write('attacker', 200, { body: body(PROBER_TOKEN), headers: hdr })],
    ]
    assert.deepEqual(custodyOf(steps).v, {
      kind: 'unproven',
      code: 'control_forgery_plane_unproven',
      carrier: null,
    })
  })
})

describe('H1 scope: only an unsafe-method control that may be a denial', () => {
  test('a refused write needs custody; a served write or a refused read does not', () => {
    const { p, arm } = seal([
      ['refused', write('outsider', 403)],
      ['served', write('outsider', 200)],
      ['read', { ...read('outsider'), ...res(403, { error: 'forbidden' }) }],
    ])
    assert.equal(needsForgeryPlaneCustody(p, arm('refused')), true)
    assert.equal(needsForgeryPlaneCustody(p, arm('served')), false)
    assert.equal(needsForgeryPlaneCustody(p, arm('read')), false)
  })
})

describe('H2 postControlReReadMiss: the owner re-reads after the last unsafe control', () => {
  const miss = (steps: readonly Step[], reRead = 'check') => {
    const { p, arm } = seal(steps)
    return postControlReReadMiss(p, arm('probe'), arm('before'), arm(reRead), [
      arm('anon'),
      arm('peer'),
    ])
  }
  const before: Step = ['before', read('owner')]
  const controls: Step[] = [
    ['anon', write(null, 401)],
    ['peer', write('outsider', 403)],
  ]
  const probe: Step = ['probe', write('attacker', 200)]

  test('the cited re-read strictly between the controls and the probe', () => {
    assert.equal(miss([before, ...controls, ['check', read('owner')], probe]), null)
  })
  test('FP: the only re-read precedes the controls', () => {
    assert.equal(
      miss([before, ['check', read('owner')], ...controls, probe]),
      'post_control_re_read_missing',
    )
  })
  test('an uncited owner read of the baseline request, byte-identical to the baseline, stands in', () => {
    const steps: Step[] = [
      before,
      ['check', read('owner')],
      ...controls,
      ['echo', read('owner')],
      probe,
    ]
    assert.equal(miss(steps), null)
  })
  test('FP: an uncited read whose body moved (the control committed) never stands in', () => {
    const moved = read('owner', { id: 'it-1', archived: true })
    const steps: Step[] = [before, ['check', read('owner')], ...controls, ['echo', moved], probe]
    assert.equal(miss(steps), 'post_control_re_read_missing')
  })
  test("FP: another principal's identical read never stands in for the owner's", () => {
    const steps: Step[] = [
      before,
      ['check', read('owner')],
      ...controls,
      ['echo', read('outsider')],
      probe,
    ]
    assert.equal(miss(steps), 'post_control_re_read_missing')
  })
})

// ---- R3-05 corpus: r305-gap2a-h1-h2-fp ----

const CASE = 'r305-gap2a-h1-h2-fp'
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly SealerPin[]
}
const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe(`R3-05: ${CASE} corpus sealer pins`, () => {
  test('a rejecting FP case pinning every mandatory H1 / H2 / 2A-2 reject beside a confirming clean twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/causal/principal-echo.ts'))
    const pins = corpus.causalSealerPins
    assert.ok(pins.some(p => p.side === 'tp' && p.expected.confirmed))
    const reasons = pins.filter(p => p.side === 'fp').map(p => p.expected.reason)
    for (const r of [
      'causal_boundary_uncontrolled:control_forgery_plane_unproven',
      'causal_boundary_uncontrolled:control_replays_probe_echo',
      'causal_boundary_uncontrolled:obligation:control_after_probe',
      'causal_boundary_uncontrolled:control_not_denied:request_drift',
    ])
      assert.ok(reasons.includes(r), r)
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = settle(pin.request)
      assert.equal(r.confirmed, pin.expected.confirmed, verdictOf(r))
      if (!pin.expected.confirmed) assert.equal(verdictOf(r), pin.expected.reason)
    })
})

/**
 * `form_submission` end to end on a canary-less cross-tenant typed delta (`tenancy_canary` request): each principal
 * fetches its own form token as JSON (a non-JSON render is a blind `issued` plane the grant window vetoes, fail closed),
 * and the peer control re-arms its own token in the `x-csrf-token` header.
 */
describe('H1 form_submission end to end (kernel.evaluateCausalProof)', () => {
  const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
  const NOTE = '/api/notes/n-1'
  const csrf = (t: string | null): Record<string, string> =>
    t === null ? {} : { 'x-csrf-token': t }
  const note = (who: string | null, status: number, t: string | null): Raw => ({
    method: 'PATCH',
    pathAndQuery: NOTE,
    requestHeaders: { ...plane(who, csrf(t)), 'content-type': 'application/json' },
    requestBody: JSON.stringify({ code: MINT }),
    ...res(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
  })
  const tokenOf = (who: string, t: string): Raw => ({
    method: 'GET',
    pathAndQuery: '/api/csrf',
    requestHeaders: plane(who),
    ...res(200, { csrfToken: t }),
  })
  const getNote = (code: string): Raw => ({
    method: 'GET',
    pathAndQuery: NOTE,
    requestHeaders: plane('owner'),
    ...res(200, { id: 'n-1', code }),
  })
  const round = (o: { peerRender: boolean; peerToken: string }): CausalProofRequest => {
    const steps: Step[] = [
      ['prober-token', tokenOf('attacker', PROBER_TOKEN)],
      ...(o.peerRender ? [['peer-token', tokenOf('outsider', PEER_TOKEN)] as const] : []),
      [
        'create',
        {
          method: 'POST',
          pathAndQuery: '/api/notes',
          requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
          requestBody: '{"code":"0"}',
          ...res(201, { id: 'n-1', code: '0' }),
        },
      ],
      ['baseline', getNote('0')],
      ['outsider', note('outsider', 403, o.peerToken)],
      ['anon', note(null, 401, PROBER_TOKEN)],
      ['probe', note('attacker', 200, PROBER_TOKEN)],
      ['readback', getNote(MINT)],
    ]
    const persona = (r: Raw) => (r.requestHeaders?.['cookie'] ?? '').slice('sid='.length) || null
    return {
      family: 'tenancy_canary',
      ledger: steps.map(([tag, r], i) => ({
        origin: ORIGIN,
        ...r,
        actorPersona: persona(r),
        exchangeId: tag,
        seq: i + 1,
      })),
      probe: 'probe',
      create: 'create',
      entityPath: [{ kind: 'key', key: 'id' }],
      fieldPath: [{ kind: 'key', key: 'code' }],
      hostMints: [
        { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
      ],
      rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
      otherWrites: [],
      outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
      anon: 'anon',
      victimTenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
      anchor: { kind: 'owner_readback' },
      runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
    } as CausalProofRequest
  }

  /** `peer_denied` discharged on the round's own sealed ledger (the H1 custody of the outsider control alone). */
  const peerDischarge = (o: { peerRender: boolean; peerToken: string }) => {
    const req = round(o)
    const facts = buildEvidenceFactGraph({ exchanges: req.ledger }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const arm = (tag: string): CustodyArm => {
      const a = p.arm(facts.find(f => f.exchangeId === tag)!)
      assert.ok(a, tag)
      return a
    }
    const probe = arm('probe')
    const ctrl = arm('outsider')
    return {
      custody: assessForgeryPlaneCustody(p, ctrl, probe),
      discharge: dischargeNegControl(
        p,
        { dimension: 'cross_tenant', probe },
        { kind: 'peer_denied', ctrl, tenancy: 'cross_tenant' },
      ),
    }
  }

  test('TP control: the peer re-armed the token its own session fetched discharges peer_denied', () => {
    const r = peerDischarge({ peerRender: true, peerToken: PEER_TOKEN })
    assert.equal(r.custody.kind, 'form_plane')
    assert.ok(r.discharge.ok, JSON.stringify(r.discharge))
  })
  test("NC-B1: the anonymous control replaying the prober's token never credits its 401, end to end", () => {
    assert.equal(
      verdictOf(settle(round({ peerRender: true, peerToken: PEER_TOKEN }))),
      'causal_boundary_uncontrolled:control_not_denied:forgery_plane_drift',
    )
  })
  test('FP: the same re-armed header with no peer-own token fetch is unproven', () => {
    assert.equal(
      verdictOf(settle(round({ peerRender: false, peerToken: PEER_TOKEN }))),
      'causal_boundary_uncontrolled:control_forgery_plane_unproven',
    )
  })
  test("FP: the peer control replays the prober's token (echo)", () => {
    const r = peerDischarge({ peerRender: true, peerToken: PROBER_TOKEN })
    assert.deepEqual(r.custody, {
      kind: 'unproven',
      code: 'control_replays_probe_echo',
      carrier: null,
    })
    assert.ok(!r.discharge.ok)
    // NC-B1: the shared attested digest is judged on the control's plane first (`forgery_plane_drift`).
    assert.equal(
      verdictOf(settle(round({ peerRender: true, peerToken: PROBER_TOKEN }))),
      'causal_boundary_uncontrolled:control_not_denied:forgery_plane_drift',
    )
  })
})
