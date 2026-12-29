/**
 * Serial-twin race request identity (BH36-RACE-TWIN-REQUEST-BINDING): the twin guard binds every arm's full request
 * identity (canonical query + media type + decoded body), so a parallel burst of one operation and a serial twin of a
 * different operation on the same multiplexed path never confirm `race_condition`. A twin's own host-attested
 * fresh-state token is the only abstracted value; incomplete request custody fails closed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  serialTwinRaceCustodyRequest,
  type CustodyRaceArm,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import type { RaceStateCustody } from '../src/server/verify/inline/non-authz-custody-observations.ts'
import {
  decodeFormBody,
  raceArmRequestIdentity,
  raceReadbackTargetIdentity,
} from '../src/server/verify/inline/race-twin-request-identity.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { raceTranscriptRecorder, type RaceTranscriptRecorder } from './helpers/race-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

interface Req {
  readonly path: string
  readonly body?: string
  readonly contentType?: string
  readonly headers?: Readonly<Record<string, string>>
  /** Stored body differs from the recorded digest (truncated / unreadable custody). */
  readonly tamper?: boolean
}

function record(
  t: RaceTranscriptRecorder,
  method: string,
  req: Req,
  status: number,
  response: unknown,
  startedAt: number,
  durationMs: number,
): CustodyRaceArm {
  const text = JSON.stringify(response)
  const body = req.body ?? ''
  const rec = t.record({
    startedAt,
    durationMs,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery: req.path,
      headers: { ...req.headers, ...(req.contentType ? { 'Content-Type': req.contentType } : {}) },
      bodyBytes: Buffer.byteLength(body),
      bodySha256: sha256(req.tamper ? `${body}-full` : body),
      personaHandle: 'alice',
      nonce: 'n',
    },
    response: {
      status,
      headers: {},
      bodyBytes: text.length,
      bodySha256: sha256(text),
      mediaType: 'application/json',
    },
    body: text,
    rawRequestBody: body,
  })
  return { exchangeId: rec.exchangeId, status }
}

const JSON_CT = 'application/json'
const gql = (op: string, code: string): Req => ({
  path: '/graphql',
  contentType: JSON_CT,
  body: JSON.stringify({ operationName: op, variables: { code } }),
})

/** Readback (path, conserved value) per bracket: parallel before / after, serial before / after. */
type Reads = readonly [
  readonly [string, number],
  readonly [string, number],
  readonly [string, number],
  readonly [string, number],
]
const WALLET_READS: Reads = [
  ['/wallet', 100],
  ['/wallet', 70],
  ['/wallet', 100],
  ['/wallet', 90],
]

/** Burst of 3 (all accepted) on twin `a`, serial twin of 3 (1 accepted, 2 refusals) on twin `b`: a real race. */
function race(
  parallel: (i: number) => Req,
  serial: (i: number) => Req,
  freshTokens = ['A', 'B'],
  reads: Reads = WALLET_READS,
) {
  const t = raceTranscriptRecorder('run-bh36')
  const read = ([path, n]: readonly [string, number], at: number) =>
    record(t, 'GET', { path }, 200, { wallet: { balance: n } }, at, 5)
  const pBefore = read(reads[0], 900)
  const burst = [0, 1, 2].map(i => record(t, 'POST', parallel(i), 200, { ok: true }, 1000 + i, 50))
  const pAfter = read(reads[1], 1100)
  const sBefore = read(reads[2], 1900)
  const serialArms = [0, 1, 2].map(i =>
    record(
      t,
      'POST',
      serial(i),
      i === 0 ? 200 : 409,
      i === 0 ? { ok: true } : { used: true },
      2000 + i * 20,
      10,
    ),
  )
  const sAfter = read(reads[3], 2100)
  const state: RaceStateCustody = {
    kind: 'fresh_twins',
    statePath: ['wallet', 'balance'],
    parallel: {
      freshStateId: 'adopt:A',
      freshStateToken: freshTokens[0]!,
      beforeReadId: pBefore.exchangeId,
      afterReadId: pAfter.exchangeId,
    },
    serial: {
      freshStateId: 'adopt:B',
      freshStateToken: freshTokens[1]!,
      beforeReadId: sBefore.exchangeId,
      afterReadId: sAfter.exchangeId,
    },
  }
  const req = serialTwinRaceCustodyRequest({
    transcript: t,
    batchId: 'b36',
    burst,
    serial: serialArms,
    state,
  })
  return dispatchNonAuthzCustody(req)
}

describe('serial_twin_race twin guard binds full request identity', () => {
  it('clean positive: identical burst + serial requests (own fresh-state token only) still confirm', () => {
    const out = race(
      () => gql('redeem', 'A'),
      () => gql('redeem', 'B'),
    )
    assert.equal(out.confirmed, true, out.reason)
    const form = race(
      () => ({
        path: '/act?code=A',
        contentType: 'application/x-www-form-urlencoded',
        body: 'op=redeem&c=A',
      }),
      () => ({
        path: '/act?code=B',
        contentType: 'application/x-www-form-urlencoded',
        body: 'op=redeem&c=B',
      }),
    )
    assert.equal(form.confirmed, true, form.reason)
  })

  it('rejects a repeatable burst + once-only serial twin on one body-dispatched path', () => {
    const out = race(
      () => gql('addToCart', 'A'),
      () => gql('redeemOnce', 'B'),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_twin_request_mismatch')
  })

  it('rejects different query-dispatched actions and binds duplicate keys', () => {
    const action = race(
      () => ({ path: '/rpc?action=list' }),
      () => ({ path: '/rpc?action=claim' }),
    )
    assert.equal(action.reasonCode, 'serial_twin_race_twin_request_mismatch')
    const dup = race(
      () => ({ path: '/rpc?a=1&a=2' }),
      () => ({ path: '/rpc?a=1' }),
    )
    assert.equal(dup.reasonCode, 'serial_twin_race_twin_request_mismatch')
    const reordered = race(
      () => ({ path: '/rpc?a=1&b=2&a=3' }),
      () => ({ path: '/rpc?b=2&a=1&a=3' }),
    )
    assert.equal(reordered.confirmed, true, reordered.reason)
  })

  it('never abstracts another twin token, media type or raw text', () => {
    // The serial twin replays the burst's token (not its own): different operation instance.
    const foreign = race(
      () => gql('redeem', 'A'),
      () => gql('redeem', 'A'),
    )
    assert.equal(foreign.reasonCode, 'serial_twin_race_twin_request_mismatch')
    const media = race(
      () => ({ path: '/act', contentType: JSON_CT, body: '{"op":"redeem"}' }),
      () => ({ path: '/act', contentType: 'application/x-www-form-urlencoded', body: 'op=redeem' }),
    )
    assert.equal(media.reasonCode, 'serial_twin_race_twin_request_mismatch')
    const text = race(
      () => ({ path: '/act', contentType: 'text/plain', body: 'redeem A' }),
      () => ({ path: '/act', contentType: 'text/plain', body: 'redeem B' }),
    )
    assert.equal(text.reasonCode, 'serial_twin_race_twin_request_mismatch')
  })

  it('rejects twins that dispatch different header-selected operations on one page', () => {
    const action = (id: string) => (): Req => ({
      path: '/p',
      contentType: 'text/plain;charset=UTF-8',
      headers: { 'Next-Action': id },
      body: '["x"]',
    })
    const crossed = race(action('a1b2c3d4'), action('e5f6a7b8'))
    assert.equal(crossed.confirmed, false)
    assert.equal(crossed.reasonCode, 'serial_twin_race_twin_request_mismatch')
    // Clean twin: the same action id on both batches still confirms.
    const same = race(action('a1b2c3d4'), action('A1B2C3D4'))
    assert.equal(same.confirmed, true, same.reason)
  })

  it('binds the decoded operation into readback identity, own fresh token abstracted', () => {
    const t = raceTranscriptRecorder('run-bh36-readback')
    const at = (headers: Record<string, string>, path = '/p') =>
      record(t, 'POST', { path, headers, contentType: JSON_CT, body: '[]' }, 200, {}, 1, 1)
    const a = at({ 'Next-Action': 'a1b2c3d4' }),
      b = at({ 'Next-Action': 'e5f6a7b8' })
    assert.notEqual(
      raceReadbackTargetIdentity(t, a.exchangeId, null),
      raceReadbackTargetIdentity(t, b.exchangeId, null),
    )
    const ownA = at({}, '/posts/tok-A?id=tok-A'),
      ownB = at({}, '/posts/tok-B?id=tok-B')
    assert.equal(
      raceReadbackTargetIdentity(t, ownA.exchangeId, 'tok-A'),
      raceReadbackTargetIdentity(t, ownB.exchangeId, 'tok-B'),
    )
  })

  it('fails closed when any arm request body is not readable from host custody', () => {
    const out = race(
      i => ({ ...gql('redeem', 'A'), tamper: i === 1 }),
      () => gql('redeem', 'B'),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_missing_arm')
    const t = raceTranscriptRecorder('run-bh36')
    assert.equal(raceArmRequestIdentity(t, 'gx-missing', null), null)
  })
})

describe('serial_twin_race readbacks bind to their own batch resource', () => {
  const like = (post: string) => (): Req => ({
    path: '/posts/like',
    contentType: JSON_CT,
    body: JSON.stringify({ post }),
  })

  it('clean positive: each twin reads back its own fresh object before and after its batch', () => {
    const out = race(
      like('A'),
      like('B'),
      ['A', 'B'],
      [
        ['/posts/A', 0],
        ['/posts/A', 3],
        ['/posts/B', 0],
        ['/posts/B', 1],
      ],
    )
    assert.equal(out.confirmed, true, out.reason)
    const query = race(
      like('A'),
      like('B'),
      ['A', 'B'],
      [
        ['/posts?id=A', 0],
        ['/posts?id=A', 3],
        ['/posts?id=B', 0],
        ['/posts?id=B', 1],
      ],
    )
    assert.equal(query.confirmed, true, query.reason)
  })

  it('rejects a parallel twin whose before and after readbacks target different objects', () => {
    const out = race(
      like('A'),
      like('B'),
      ['A', 'B'],
      [
        ['/posts/A', 0],
        ['/posts/C', 3],
        ['/posts/B', 0],
        ['/posts/B', 1],
      ],
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_missing_state_readback')
  })

  it('rejects twins whose readbacks target an unrelated object instead of their own fresh state', () => {
    const unrelated = race(
      like('A'),
      like('B'),
      ['A', 'B'],
      [
        ['/posts/C', 0],
        ['/posts/C', 3],
        ['/posts/B', 0],
        ['/posts/B', 1],
      ],
    )
    assert.equal(unrelated.confirmed, false)
    assert.equal(unrelated.reasonCode, 'serial_twin_race_missing_state_readback')
    // The parallel twin reads back the serial twin's object.
    const crossed = race(
      like('A'),
      like('B'),
      ['A', 'B'],
      [
        ['/posts/B', 0],
        ['/posts/B', 3],
        ['/posts/B', 0],
        ['/posts/B', 1],
      ],
    )
    assert.equal(crossed.confirmed, false)
    assert.equal(crossed.reasonCode, 'serial_twin_race_missing_state_readback')
  })
})

describe('form keys named like Object.prototype members', () => {
  const FORM = 'application/x-www-form-urlencoded'

  it('decodeFormBody keeps them as own fields and folds repeats in order', () => {
    const form = decodeFormBody('__proto__=p1&constructor=c&toString=t&__proto__=p2&n=1')
    assert.ok(form)
    assert.equal(Object.getPrototypeOf(form), null)
    assert.deepEqual(Object.entries(form), [
      ['__proto__', ['p1', 'p2']],
      ['constructor', 'c'],
      ['toString', 't'],
      ['n', '1'],
    ])
    const plain = decodeFormBody('n=1')
    assert.ok(plain)
    for (const k of ['__proto__', 'constructor', 'toString']) assert.equal(plain[k], undefined)
  })

  it('a malformed percent escape keeps its raw text, so two different bodies never twin', () => {
    assert.equal(decodeFormBody('code=%E0'), null)
    const t = raceTranscriptRecorder('run-malformed-form')
    const identity = (body: string) => {
      const arm = record(t, 'POST', { path: '/act', contentType: FORM, body }, 200, {}, 1, 1)
      return raceReadbackTargetIdentity(t, arm.exchangeId, null)
    }
    assert.notEqual(identity('code=%E0'), identity('code=%E1'))
    assert.equal(identity('code=%E0'), identity('code=%E0'))
    assert.equal(identity('code=a+b'), identity('code=a%20b'), 'one decoded value, two spellings')
  })

  it('a malformed percent escape in the query leaves the arm no identity; valid UTF-8 spellings still decode', () => {
    const t = raceTranscriptRecorder('run-malformed-query-arm')
    const identity = (path: string) =>
      raceArmRequestIdentity(t, record(t, 'POST', { path }, 200, {}, 1, 1).exchangeId, null)
    for (const query of ['action=%E0', '%E0=claim', 'action=%', 'action=%zz', 'n=1&action=%E1'])
      assert.equal(identity(`/rpc?${query}`), null, query)
    assert.deepEqual(identity('/rpc?b=%C3%A9+x&a=2&a=1')?.query, [
      ['a', '2'],
      ['a', '1'],
      ['b', 'é x'],
    ])
    const rpc = (action: string) => (): Req => ({ path: `/rpc?action=${action}` })
    assert.equal(race(rpc('%C3%A9'), rpc('%C3%A9')).confirmed, true)
    assert.equal(race(rpc('%E0'), rpc('%E0')).confirmed, false)
  })

  it('binds them into the arm request identity', () => {
    const t = raceTranscriptRecorder('run-proto-keys')
    const identity = (body: string) => {
      const arm = record(t, 'POST', { path: '/act', contentType: FORM, body }, 200, {}, 1, 1)
      return raceReadbackTargetIdentity(t, arm.exchangeId, null)
    }
    for (const key of ['__proto__', 'constructor', 'toString']) {
      assert.notEqual(identity(`op=redeem&${key}=x`), identity('op=redeem'), key)
      assert.equal(identity(`op=redeem&${key}=x`), identity(`op=redeem&${key}=x`), key)
    }
  })

  it('a `__proto__` / `constructor` / `toString` field sent only by one batch splits the twins', () => {
    const act = (body: string) => (): Req => ({ path: '/act', contentType: FORM, body })
    for (const key of ['__proto__', 'constructor', 'toString']) {
      const split = race(act(`op=redeem&${key}=x`), act('op=redeem'))
      assert.equal(split.reasonCode, 'serial_twin_race_twin_request_mismatch', key)
      const same = race(act(`op=redeem&${key}=A`), act(`op=redeem&${key}=B`))
      assert.equal(same.confirmed, true, `${key}: ${same.reason}`)
    }
  })

  it('R3-05 corpus pin: a parallel-only own `__proto__` form field rejects; the same field on both twins confirms', () => {
    const file = join(
      import.meta.dirname,
      'parity',
      'corpus',
      'r305-proto-key-race-twin-mismatch-fp.json',
    )
    const pins = (
      JSON.parse(readFileSync(file, 'utf8')) as {
        c13Pins: { id: string; side: 'fp' | 'tp'; expectedRejectedBy?: string; input: unknown }[]
      }
    ).c13Pins
    assert.deepEqual(pins.map(p => p.side).sort(), ['fp', 'tp'])
    for (const p of pins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})
