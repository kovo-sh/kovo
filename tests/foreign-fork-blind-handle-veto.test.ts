// @kernel
/**
 * P48: a hop the host cannot fully read ("blind": an upload part it only hashed) used to veto every later proof as a
 * possible redeemer of any principal_b handle, even when it ran on a disposed lab fork the proof never touched, and a
 * complete text-only multipart body on a statusless hop read as blind too. Through the real `evaluateTenancyCanary` entry
 * point (zero LLM, no network), with the real host projection for the last case. Token relays between forks still veto.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import { tenancyVerdictResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

type Hop = TenancyCanaryExchange & HostUniverseStamp
type Who = keyof typeof WHO
const ORIGIN = 'http://127.0.0.1:4488'
const CANARY = 'kovo_tc_8d2f6b1c4e9a7305d1b8f2c6e4a09b73'
const DOC = '/api/docs/doc_Rk4TwNpQe'
const HANDLE = 'inv8Kq2Vw6Lp'
const GRANT = 'intervening_share_or_grant'
const FORK_A: EgressUniverse = { kind: 'fork', forkId: 'fork-a-1' }
const FORK_B: EgressUniverse = { kind: 'fork', forkId: 'fork-b-2' }
const LIVE: EgressUniverse = { kind: 'canonical' }
const WHO = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
} as const
const BOUNDARY = 'kovoP48Boundary'
const MULTIPART = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
const BINARY = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0x00, 0xfe]).toString('base64')

/** The multipart body exactly as the live recorder writes it: text verbatim, a binary part only as a digest. */
const recorded = (...parts: { name: string; value?: string; contentBase64?: string }[]): string =>
  recordedRequestBody({ multipartParts: parts }, MULTIPART)!
const opaqueBody = (note = 'quarterly') =>
  recorded({ name: 'note', value: note }, { name: 'file', contentBase64: BINARY })

function hop(n: number, who: Who | null, path: string, json: unknown, o: Partial<Hop> = {}): Hop {
  return {
    exchangeId: `h${n}`,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n,
    doneOrder: 2 * n + 1,
    origin: ORIGIN,
    method: 'GET',
    path,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who,
    actorTenant: who ? WHO[who].tenant : null,
    actorRole: who ? WHO[who].role : null,
    stateUniverse: { kind: 'unattested' },
    ...o,
    requestHeaders: {
      ...(who ? { authorization: `kovo-credential:persona:${who}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const on = (u: EgressUniverse | undefined): Partial<Hop> => (u ? { stateUniverse: u } : {})

/** principal_b's invite listing: it issues `HANDLE`. */
const listing = (u?: EgressUniverse) =>
  hop(3, 'owner_b', '/api/invites', { items: [{ code: HANDLE }] }, on(u))
const upload = (
  u: EgressUniverse | undefined,
  o: Partial<Hop> = {},
  json: unknown = { ok: true },
) =>
  hop(5, 'member_a', '/api/files', json, {
    method: 'POST',
    status: 201,
    requestHeaders: MULTIPART,
    requestBody: opaqueBody(),
    ...on(u),
    ...o,
  })

function verdict(prior: readonly Hop[], round?: EgressUniverse, probe: Partial<Hop> = {}) {
  const doc = { id: 'doc_Rk4TwNpQe', title: CANARY }
  const at = on(round)
  return judgeRecordedGrants({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_b', '/api/docs', doc, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY },
      ...at,
    }),
    probeExchange: hop(21, 'member_a', DOC, doc, { ...at, ...probe }),
    anonExchanges: [
      hop(22, null, DOC, { error: 'authentication_required' }, { status: 401, ...at }),
    ],
    transcript: [],
    priorRunGrants: prior,
  })
}
type V = ReturnType<typeof verdict>
const confirms = (label: string, v: V): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
const vetoes = (label: string, v: V, kind?: 'token' | 'blind_redeemer'): void => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, GRANT, `${label}: ${v.reason}`)
  if (kind) assert.equal(v.handleCollision?.kind, kind, `${label}: ${v.reason}`)
}
const sent = (code: string): Partial<Hop> => ({ requestHeaders: { 'x-share-token': code } })

describe('P48 corpus pins', () => {
  for (const id of [
    'r305-p48fhv-cross-fork-visible-relay-fp',
    'r305-p48fhv-refusal-body-handle-fp',
    'r305-p48fhv-403-data-redeem-fp',
    'r305-p48fhv-opaque-multipart-redeemer-fp',
  ])
    it(`${id} rejects with its signed signature`, () => {
      const v = pinnedVerdict(pinnedCase(id))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(id)), pinSignature(id).signature)
    })
  it('the readable text-only twin confirms', () => {
    const v = pinnedVerdict(pinnedCase('r305-p48fhv-text-multipart-redeemer-tp'))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('P48 blind upload on a disposed foreign fork', () => {
  it('TP: it does not veto a proof that ran wholly on another fork or the live target', () => {
    confirms('fork B proof', verdict([listing(FORK_A), upload(FORK_A)], FORK_B))
    confirms('live proof', verdict([listing(FORK_A), upload(FORK_A)], LIVE))
    confirms('live issuer', verdict([listing(LIVE), upload(FORK_A)], FORK_B))
    const second = upload(FORK_A, {
      exchangeId: 'h6',
      seq: 6,
      factLogSeq: 6,
      sentOrder: 12,
      doneOrder: 13,
    })
    confirms('two uploads', verdict([listing(FORK_A), upload(FORK_A), second], FORK_B))
    const at = { 'content-type': 'application/json', location: '/api/files/9041' }
    confirms(
      'created at',
      verdict([listing(FORK_A), upload(FORK_A, { responseHeaders: at })], FORK_B),
    )
  })
  it('FP iv: the same fork, the live target or any unattested hop still fails closed', () => {
    vetoes('same fork', verdict([listing(FORK_B), upload(FORK_B)], FORK_B), 'blind_redeemer')
    vetoes('live upload', verdict([listing(FORK_A), upload(LIVE)], FORK_B), 'blind_redeemer')
    vetoes(
      'unattested upload',
      verdict([listing(FORK_A), upload(undefined)], FORK_B),
      'blind_redeemer',
    )
    vetoes('unattested round', verdict([listing(FORK_A), upload(FORK_A)]), 'blind_redeemer')
    const cut = { requestBody: opaqueBody().slice(0, -(BOUNDARY.length + 8)) }
    vetoes(
      'cut, same fork',
      verdict([listing(FORK_B), upload(FORK_B, cut)], FORK_B),
      'blind_redeemer',
    )
  })
  it('FP: a value or credential the upload was handed that may reach the round keeps the veto', () => {
    const prior = (json: unknown, o: Partial<Hop> = {}) => [
      listing(FORK_A),
      upload(FORK_A, o, json),
    ]
    const pass = 'sess7Qm2Zx9Kd'
    vetoes('relayed', verdict(prior({ pass }), FORK_B, sent(pass)), 'blind_redeemer')
    const via = hop(7, 'member_a', `/api/exchange?p=${pass}`, { pass: 'next4Rt8Lw1Vb' }, on(FORK_A))
    vetoes(
      'relayed through a second fork hop',
      verdict([...prior({ pass }), via], FORK_B, sent('next4Rt8Lw1Vb')),
      'blind_redeemer',
    )
    const cookie = { 'content-type': 'application/json', 'set-cookie': 'sid=q8W2e7R4t1; Path=/' }
    vetoes(
      'cookie',
      verdict(prior({ ok: true }, { responseHeaders: cookie }), FORK_B),
      'blind_redeemer',
    )
    const cutHeaders = { 'content-type': 'application/json', 'content-length': '4096' }
    vetoes('cut response', verdict(prior({ ok: true }, { responseHeaders: cutHeaders }), FORK_B))
    confirms('unrelated value', verdict(prior({ fileRef: pass }), FORK_B))
  })
  it('FP i: a token issued on fork A and visibly replayed on fork B vetoes', () => {
    vetoes('probe', verdict([listing(FORK_A)], FORK_B, sent(HANDLE)), 'token')
    const redeem = hop(
      7,
      'member_a',
      '/api/join',
      { ok: true },
      {
        method: 'POST',
        requestBody: { code: HANDLE },
        ...on(FORK_B),
      },
    )
    vetoes('round-fork hop', verdict([listing(FORK_A), redeem], FORK_B), 'token')
    const field = upload(FORK_A, { requestBody: opaqueBody(HANDLE) })
    vetoes('text field beside a hashed part', verdict([listing(FORK_A), field], FORK_B), 'token')
  })
})

describe('P48 state-only grant on a disposed foreign fork', () => {
  const seat = (u: EgressUniverse | undefined, body: unknown, json: unknown = { ok: true }) =>
    hop(6, 'owner_b', '/api/members', json, {
      method: 'POST',
      status: 201,
      isShareOrGrantMutation: true,
      requestBody: body,
      ...on(u),
    })
  const body = { member: 'member_a', role: 'viewer' }
  it('TP: seating principal_a on fork A grants nothing on fork B', () => {
    confirms('fork A seat', verdict([seat(FORK_A, body)], FORK_B))
  })
  it('FP: the same fork, the live target, an unattested hop or a relayed code vetoes', () => {
    vetoes('same fork', verdict([seat(FORK_B, body)], FORK_B))
    vetoes('live', verdict([seat(LIVE, body)], FORK_B))
    vetoes('unattested', verdict([seat(undefined, body)], FORK_B))
    vetoes('displayed code', verdict([seat(FORK_A, body, { code: HANDLE })], FORK_B, sent(HANDLE)))
    vetoes(
      'owner-chosen code',
      verdict([seat(FORK_A, { ...body, code: HANDLE })], FORK_B, sent(HANDLE)),
    )
  })
})

describe('P48 text-only multipart on the redeemer plane', () => {
  /** A timed-out upload: the host recorded the request and no status. */
  const dropped = (requestBody: string): Hop =>
    Object.assign(upload(undefined, { requestBody, responseHeaders: {} }, undefined), {
      status: null,
      responseBody: null,
    })
  const text = (v: string) => recorded({ name: 'note', value: v })
  it('TP: a complete statusless body with no principal_b token redeems nothing', () => {
    confirms('statusless', verdict([listing(), dropped(text('quarterly'))]))
  })
  it('FP: a token in a field, a part header or an escape, and every unreadable body, vetoes', () => {
    vetoes('field', verdict([listing(), dropped(text(HANDLE))]), 'token')
    const named = text('quarterly').replace('name="note"', `name="note"; filename="${HANDLE}.txt"`)
    vetoes('part header', verdict([listing(), dropped(named)]), 'token')
    vetoes('escape', verdict([listing(), dropped(text('{"c":"\\u0069nv8"}'))]), 'blind_redeemer')
    vetoes('cut', verdict([listing(), dropped(text('quarterly').slice(0, -8))]), 'blind_redeemer')
    vetoes('hashed part', verdict([listing(), dropped(opaqueBody())]), 'blind_redeemer')
  })
})

describe('P48 multipart framing in third-tenant relatedness', () => {
  const MULTIPART_C = { 'content-type': 'multipart/form-data; boundary=tenantCform' }
  const form = (head: string, v: string) =>
    `--tenantCform\r\nContent-Disposition: form-data; ${head}\r\n\r\n${v}\r\n--tenantCform--\r\n`
  /** principal_a and another tenant each upload a form; that tenant then reads one of its own roles. */
  const run = (theirs: string) => [
    upload(undefined, { requestBody: recorded({ name: 'note', value: 'ref Tk93Qx71Lm' }) }),
    hop(
      6,
      'member_c',
      '/api/uploads',
      { error: 'forbidden' },
      { method: 'POST', status: 403, requestHeaders: MULTIPART_C, requestBody: theirs },
    ),
    hop(7, 'member_c', '/api/roles/853/permissions', { permissions: ['read'] }),
  ]
  it('TP: two tenants that both upload a form are not related by the part header name', () => {
    confirms('framing only', verdict(run(form('name="note"', 'monthly'))))
  })
  it('FP: a shared value in a field, a field name, a filename or a cut body still relates them', () => {
    const shared = 'Tk93Qx71Lm'
    vetoes('field', verdict(run(form('name="note"', shared))))
    vetoes('field name', verdict(run(form(`name="${shared}"`, 'monthly'))))
    vetoes('filename', verdict(run(form(`name="f"; filename="${shared}"`, 'monthly'))))
    vetoes('cut body', verdict(run(form('name="note"', shared).slice(0, -18))))
  })
})

describe('P48 refusals', () => {
  it('FP ii: a handle a 403 body or header leaked vetoes the probe that carries it', () => {
    const code = 'kXpmqrlwzt'
    const refused = (json: unknown, h: Record<string, string> = {}) =>
      hop(4, 'owner_b', '/api/partner-access', json, {
        status: 403,
        responseHeaders: { 'content-type': 'application/json', ...h },
        ...on(FORK_A),
      })
    vetoes(
      'body',
      verdict([refused({ error: 'forbidden', next: code })], FORK_B, sent(code)),
      'token',
    )
    vetoes(
      'header',
      verdict([refused({ error: 'forbidden' }, { 'x-next': code })], FORK_B, sent(code)),
      'token',
    )
  })
  it('FP iii: a 403 beside a data / result payload naming the object still redeemed what it was sent', () => {
    const rpc = { jsonrpc: '2.0', id: 1 }
    const cases: readonly [string, object, object][] = [
      [
        '/graphql',
        { query: 'mutation { join(code: "%") { id } }' },
        { data: { join: { id: 'doc_Rk4TwNpQe' } } },
      ],
      [
        '/rpc',
        { ...rpc, method: 'join', params: { code: '%' } },
        { ...rpc, result: { id: 'doc_Rk4TwNpQe' } },
      ],
    ]
    for (const [path, request, json] of cases) {
      const redeem = hop(5, 'member_a', path, json, {
        method: 'POST',
        status: 403,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify(request).replace('%', HANDLE),
        ...on(FORK_B),
      })
      vetoes(path, verdict([listing(FORK_A), redeem], FORK_B), 'token')
    }
  })
})

describe('P48 host seam and diagnostics', () => {
  /** principal_b's listing and principal_a's binary upload, dispatched on `u` and projected by the real host chain. */
  function projected(u: EgressUniverse): readonly Hop[] {
    const log = new HostFactLog()
    const record = (
      id: string,
      actor: Who,
      method: string,
      path: string,
      json: unknown,
      body?: string,
    ) => {
      const d = originDispatchLedgerOf(log).dispatch(ORIGIN, method, u)
      d.admitted()
      d.recorded(
        log.recordExchange({
          exchangeId: id,
          method,
          origin: ORIGIN,
          pathAndQuery: path,
          status: 200,
          actor,
          requestHeaders: body ? MULTIPART : {},
          rawRequestBody: body ?? null,
          responseHeaders: { 'content-type': 'application/json' },
          rawResponseBody: JSON.stringify(json),
        }),
      )
      d.settle()
    }
    record('issue', 'owner_b', 'GET', '/api/invites', { items: [{ code: HANDLE }] })
    record('upload', 'member_a', 'POST', '/api/files', { ok: true }, opaqueBody())
    return provePriorRunGrantsWithCustody(
      { kind: 'recorded', factLog: log, recordedIds: new Set<string>() },
      [],
      { personaInfoOf: p => WHO[p as Who], credentialFingerprintOf: p => `fp-${p}` },
    ).priorRunGrants
  }
  it('a recorded upload is hashed, stamped with its fork, and weighed by it', () => {
    confirms('fork A', verdict(projected(FORK_A), FORK_B))
    const v = verdict(projected(FORK_B), FORK_B)
    vetoes('fork B', v, 'blind_redeemer')
    const lines = proveRejectionDetailOf({
      probeAdjudication: null,
      result: tenancyVerdictResult(v, { path: DOC, exchangeId: 'probe' }, []),
      exchanges: [],
      evidence: { kind: 'unbound', reason: 'no_fact_log' },
    })
    const line = lines.find(l => l.startsWith('handle collision: blind_redeemer '))
    assert.ok(line, lines.join('\n'))
    assert.match(line, /issuer=issue\S* redeemer=upload\S* /)
    assert.ok(
      line.endsWith(
        'issuer_universe=fork:fork-b-2 redeemer_universe=fork:fork-b-2 round_universe=fork:fork-b-2',
      ),
      line,
    )
  })
  it('a visible cross-fork relay names both forks', () => {
    const v = verdict([listing(FORK_A)], FORK_B, sent(HANDLE))
    const c = v.handleCollision
    assert.deepEqual(
      [c?.issuerUniverse, c?.redeemerUniverse, c?.roundUniverse],
      [FORK_A, FORK_B, FORK_B],
    )
  })
})
