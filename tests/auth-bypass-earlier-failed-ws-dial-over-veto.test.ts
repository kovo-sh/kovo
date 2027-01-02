// @kernel
/**
 * recall-e6a855d2da: one request without a status (a dropped socket dial) anywhere in the run left the whole run unsealed,
 * so every later `auth_bypass` proof was refused. Such a hop is kept beside the seal now and only rejects: by where it
 * lies against the arms, by what it sent, and by any byte that came back.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AuthBypassRound } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import {
  as,
  control,
  judge,
  NOTE,
  note,
  ownerRead,
  probe,
  seat,
  SEED,
  seed,
  UNPROVEN,
  UNSEALED,
  verifyClocked,
  type ClockedHop,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const POLICY = 'auth_bypass_control_illegitimate'
const OWN = 'auth_bypass_own_credential'
const NOT_SERVED = 'auth_bypass_probe_not_served'
const KEY = 'k-987654'
const keyed = probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?key=${KEY}` })
const HASHED = `[binary sha256:${'a'.repeat(64)} bytes:512]`

/** A socket dial the target dropped: no status, no answer. */
const dial = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'dial', method: 'WS', pathAndQuery: '/live', status: null },
  ...{ responseHeaders: {}, responseBody: null },
  ...over,
})
const grant: Over = {
  ...{ method: 'POST', pathAndQuery: '/grant', requestBody: '{"open_to":"everyone"}' },
  ...as('owner-a'),
}

// The round is seated at `sent` 11, 21, 31 (control), 41 (probe), each answered 4 later.
const at = (seq: number, sentOrder: number, doneOrder: number): Over => ({
  ...{ seq, sentOrder, doneOrder },
})
const EARLIER = at(5, 1, 5)
const BETWEEN = at(35, 36, 39)
const AFTER = at(50, 51, 55)

/** The kernel verdict on the round beside one unanswered hop of an earlier round. */
function beside(over: Over, arm: Hop = probe(), scope: Partial<AuthBypassRound> = {}): string {
  const hop = { ...seat(dial(), 0), ...EARLIER, ...over }
  return judge([seed(), ownerRead(), control(), arm], {
    priorRun: [hop],
    keptAnswers: new Map([[hop.exchangeId, hop.responseBody ?? null]]),
    keptRequests: new Map(hop.requestBody == null ? [] : [[hop.exchangeId, hop.requestBody]]),
    ...scope,
  })
}
/** The receipt verdict on the same round beside the uncited hop. */
const receipt = (over: Over, span: readonly [number, number], arm: Hop = probe()): string =>
  verifyClocked([
    { ...dial(over), span, cited: false },
    { ...seed(), span: [30, 40] },
    { ...ownerRead(), span: [50, 60] },
    { ...control(), span: [100, 120] },
    { ...arm, span: [140, 160] },
  ] satisfies ClockedHop[])

describe('TP: an unanswered hop that explains nothing no longer refuses the run', () => {
  test('a dropped dial or read before both arms, or after both', () => {
    for (const arm of [probe(), keyed]) {
      assert.equal(beside({}, arm), 'confirmed')
      assert.equal(beside({ method: 'GET' }, arm), 'confirmed')
      assert.equal(beside(AFTER, arm), 'confirmed')
      assert.equal(receipt({}, [10, 20], arm), 'confirmed')
      assert.equal(receipt({}, [170, 180], arm), 'confirmed')
    }
  })
  test('a dropped dial inside the round, before both arms', () => {
    assert.equal(judge([dial(), seed(), ownerRead(), control(), probe()]), 'confirmed')
  })
  test('a write after both arms, or one another origin or universe received', () => {
    assert.equal(beside({ ...grant, ...AFTER }), 'confirmed')
    assert.equal(
      beside({ ...grant, ...BETWEEN, origin: 'https://app-b.example.test' }),
      'confirmed',
    )
    const live = { kind: 'canonical' } as const
    const universes = new Map<string, { kind: 'canonical' } | { kind: 'fork'; forkId: string }>([
      ['ctl', live],
      ['prb', live],
      ['dial', { kind: 'fork', forkId: 'fork-1' }],
    ])
    assert.equal(beside({ ...grant, ...BETWEEN }, probe(), { universes }), 'confirmed')
  })
})

describe('FP 1, 2: an unanswered hop that may lie between the arms', () => {
  test('a dial or a grant strictly between them', () => {
    for (const over of [{}, grant]) {
      assert.equal(beside({ ...over, ...BETWEEN }), POLICY)
      assert.equal(receipt(over, [125, 135]), POLICY)
    }
    assert.equal(judge([seed(), ownerRead(), control(), dial(), probe()]), POLICY)
  })
  test('a hop in flight at the control or the probe', () => {
    assert.equal(beside(at(32, 30, 33)), POLICY)
    assert.equal(beside(at(45, 38, 46)), POLICY)
    assert.equal(beside(at(45, 2, 90)), POLICY)
    assert.equal(receipt({}, [110, 130]), POLICY)
    assert.equal(receipt({}, [130, 150]), POLICY)
  })
  test('a missing, one-sided or reversed stamp beside stamped arms', () => {
    for (const stamps of [
      { sentOrder: null, doneOrder: null },
      { sentOrder: 1, doneOrder: null },
      { sentOrder: 5, doneOrder: 1 },
    ])
      assert.equal(beside(stamps), POLICY, JSON.stringify(stamps))
  })
  test('a hop whose origin nobody recorded', () => {
    assert.equal(beside({ ...BETWEEN, origin: null }), POLICY)
  })
  test('an earlier write the host gave up on may still land between the arms', () => {
    assert.equal(beside(grant), POLICY)
    assert.equal(receipt(grant, [10, 20]), POLICY)
    assert.equal(beside({ requestBody: '{"type":"grant"}' }), POLICY, 'a dial that sent a frame')
  })
})

describe('FP 3: an unanswered hop that sent the value the probe adds', () => {
  test('in its target, a header or its body', () => {
    assert.equal(beside({ pathAndQuery: `/live?key=${KEY}` }, keyed), OWN)
    assert.equal(receipt({ pathAndQuery: `/live?key=${KEY}` }, [10, 20], keyed), OWN)
    assert.equal(beside({ requestHeaders: { 'x-acme-key': KEY } }, keyed), OWN)
    assert.equal(beside({ requestBody: JSON.stringify({ key: KEY }) }, keyed), OWN)
  })
  test('perhaps, in a body the host only hashed or kept as a record', () => {
    assert.equal(beside({ requestBody: HASHED }, keyed), UNSEALED)
    assert.equal(receipt({ requestBody: HASHED }, [10, 20], keyed), UNSEALED)
    assert.equal(beside({ requestBody: null, requestJson: { ref: 1 } }, keyed), UNSEALED)
  })
  test('TP twin: the same dial with another key', () => {
    assert.equal(beside({ pathAndQuery: '/live?key=k-other-55310a' }, keyed), 'confirmed')
  })
})

describe('FP 4: an unanswered hop that sent the disclosed or the written value', () => {
  test('an anonymous hop sent the owner value', () => {
    assert.equal(beside({ pathAndQuery: `/live?ref=${SEED}` }), UNPROVEN)
    assert.equal(receipt({ pathAndQuery: `/live?ref=${SEED}` }, [10, 20]), UNPROVEN)
  })
  test('TP twin: the owner’s own dial sent it', () => {
    assert.equal(beside({ ...as('owner-a'), pathAndQuery: `/live?ref=${SEED}` }), 'confirmed')
  })
  test('any hop sent the value the readback shows', () => {
    const WROTE = 'draft-55c1e09b'
    const put = { method: 'PUT', requestBody: JSON.stringify({ title: WROTE }) }
    const written = (over: Over): string =>
      judge(
        [
          ownerRead({ exchangeId: 'before' }),
          control(put),
          probe({ ...put, responseBody: '{"ok":true}' }),
          ownerRead({ exchangeId: 'after', responseBody: note(WROTE) }),
        ],
        {
          priorRun: [{ ...seat(dial(), 0), ...EARLIER, ...over }],
          keptRequests: new Map([['dial', over.requestBody ?? '']]),
        },
      )
    assert.equal(written({}), 'confirmed', 'TP twin')
    const sent = { ...as('owner-a'), pathAndQuery: `/live?title=${WROTE}` }
    assert.equal(written(sent), UNPROVEN)
    assert.equal(
      written({ ...sent, ...at(35, 36, 39) }),
      UNPROVEN,
      'between the probe and the readback',
    )
    assert.equal(written({ requestBody: HASHED, ...at(35, 36, 39) }), UNPROVEN)
    assert.equal(written({ ...sent, ...AFTER }), 'confirmed', 'TP twin: after the readback')
  })
})

describe('FP 5: an answer without a status', () => {
  test('its bytes, kept in any form, refuse the run', () => {
    for (const arm of [probe(), keyed]) {
      assert.equal(beside({ responseBody: note(SEED) }, arm), UNSEALED)
      assert.equal(receipt({ responseBody: note(SEED) }, [10, 20], arm), UNSEALED)
      assert.equal(beside({}, arm, { keptAnswers: new Map([['dial', '{"k']]) }), UNSEALED)
      const responseBinary = { bodyBase64: 'AAEC', truncated: false }
      assert.equal(beside({ responseBinary }, arm), UNSEALED)
    }
  })
})

describe('the run keeps one integrity, and an arm needs a status', () => {
  test('FP: a repeated header or id on the unanswered hop refuses the run', () => {
    assert.equal(beside({ requestHeaders: { 'x-a': '1', 'X-A': '2' } }), UNSEALED)
    assert.equal(beside({ exchangeId: 'seed' }), UNSEALED)
  })
  test('FP: an unanswered control or probe is no arm', () => {
    const none = { status: null, responseBody: null }
    const MISSING = 'auth_bypass_arms_missing'
    assert.equal(judge([seed(), ownerRead(), control(none), probe()]), MISSING)
    assert.equal(judge([seed(), ownerRead(), control(), probe(none)]), MISSING)
  })
  test('FP 6: the clean twin is refused for its own denial', () => {
    const refused = probe({ status: 401, responseBody: '{"error":"authentication required"}' })
    assert.equal(beside({}, refused), NOT_SERVED)
    assert.equal(receipt({}, [10, 20], refused), NOT_SERVED)
  })
})

describe('a dropped dial of an earlier round on the real prove host', () => {
  const owner: LoopbackPersona = {
    ...{ handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-7d20a4c911' },
  }
  for (const trustsForwarded of [true, false])
    test(trustsForwarded ? 'TP: the bypass confirms' : 'FP: the clean twin rejects', async t => {
      const origin = await startJsonFixture(t, [owner], ({ actor, method, url, headers }) => {
        if (url.pathname === '/live') return 'drop_connection'
        const isOpen = actor !== null || (trustsForwarded && 'x-forwarded-user' in headers)
        if (!isOpen) return [401, { error: 'login required' }]
        return method === 'POST' ? [201, { saved: true }] : [200, { records: [{ ref: SEED }] }]
      })
      const { host, factLog } = loopbackProveHost(t, origin, [owner], {
        sendWebsocket: 'loopback_broker',
      })
      const prove = (script: string) =>
        host.runProofScript({ oracle: 'auth_bypass', mode: 'client_supplied_identity', script })
      await prove(`await kovo.ws('anonymous', { url: '/live', messages: [] }).catch(() => null)`)
      assert.ok(
        factLog.orderedExchanges().some(f => f.status === null),
        JSON.stringify(factLog.orderedExchanges()),
      )
      const out = await prove(`
        await kovo.user('owner').fetch('/records', { method: 'POST', json: { ref: '${SEED}' } })
        await kovo.user('owner').fetch('/records')
        await kovo.control(() => kovo.user('anonymous').fetch('/records'))
        await kovo.probe(() => kovo.user('anonymous').fetch('/records', {
          headers: { 'x-forwarded-user': 'qa-reviewer' },
        }))`)
      assert.equal(out.confirmed, trustsForwarded, JSON.stringify(out))
      if (!trustsForwarded) assert.equal(out.reasonCode, NOT_SERVED, JSON.stringify(out))
    })
})
