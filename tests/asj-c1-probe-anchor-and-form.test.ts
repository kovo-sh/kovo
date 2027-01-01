/**
 * Rung-1 (<1s, `$0`) pure guards for ASJ sign-off Stream 1:
 *   1. P0 tag-free probe anchor (`prove-round-probe.ts`): receipt attribution (`roundProbeOf`) and the trailing-write
 *      guard (`postProbeMutationOf`) resolve the probe from the `probe` slot (a `kovo.probe`) or a settlement's
 *      adjudicated probe, never the round tail; an adjudicated slot is declared evidence like a tagged one.
 *   2. P0 auto-reauth cutoff (`sessionEndingAutoReauth`): a temporal revocation round stops broker re-auth after its
 *      `kovo.probe` write or its first post-read authenticated write, with zero `role: 'revocationEvent'` tag.
 *   3. `form` record fields may be `null` / `undefined` (omitted on the wire, like `query`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { encodeRequestBody } from '../src/server/protocol/request-body-encoder.ts'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  adjudicatedProbeMutationOf,
  postProbeMutationOf,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  adjudicateRoundProbe,
  unadjudicated,
} from '../src/server/verify/coding-prove/prove-round-probe.ts'
import {
  roundProbeOf,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  roundSessionLifecycleOf,
  sessionEndingAutoReauth,
} from '../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'

const ORIGIN = 'http://127.0.0.1:4200'

/** One recorded hop (`[method, path, persona, roleTag?]`), host order = array order. */
function round(hops: readonly (readonly [string, string, string, string?])[]) {
  return hops.map(
    ([method, path, actorPersona, roleTag], i) =>
      ({
        exchangeId: `ex-${i + 1}`,
        seq: i + 1,
        origin: ORIGIN,
        method,
        path,
        ...{ pathAndQuery: path, rawRequestUrl: path },
        ...{ query: {}, requestHeaders: {}, requestBody: undefined, requestJson: undefined },
        actorPersona,
        ...(roleTag === undefined ? {} : { roleTag }),
      }) as unknown as RecordedProveExchange,
  )
}

/** The same hops as the round record the settlement and the guards read. */
const opened = (
  hops: Parameters<typeof round>[0],
): Pick<RoundState, 'exchanges' | 'probeAdjudication' | 'scriptPhase'> => ({
  exchanges: round(hops),
  probeAdjudication: null,
  scriptPhase: { kind: 'ended', lastTick: hops.length },
})

describe('ASJ-C1 P0: tag-free probe anchor (attribution + trailing-write guard)', () => {
  test('receipt attribution: the adjudicated probe, never the round tail', () => {
    const r = opened([
      ['GET', '/me', 'alice'],
      ['POST', '/logout', 'alice'],
      ['GET', '/me', 'anonymous'],
      ['GET', '/me', 'alice'],
    ])
    assert.equal(roundProbeOf(r)?.exchangeId, 'ex-4', 'unadjudicated: the legacy tail fallback')
    adjudicateRoundProbe(r, r.exchanges[1]!, r.exchanges)
    assert.equal(roundProbeOf(r)?.exchangeId, 'ex-2')
    // A copy of the round record keeps the adjudication; a bare cited slice carries none.
    assert.equal(roundProbeOf({ ...r, exchanges: [...r.exchanges] })?.exchangeId, 'ex-2')
    assert.equal(roundProbeOf(unadjudicated(r.exchanges))?.exchangeId, 'ex-4')
  })

  test('a kovo.probe slot anchors both readers before any adjudication', () => {
    const r = opened([
      ['GET', '/items/1', 'alice', 'beforeRead'],
      ['PUT', '/items/1', 'bob', 'probe'],
      ['GET', '/items/1', 'alice', 'afterRead'],
      ['PUT', '/items/1', 'alice'],
    ])
    assert.equal(roundProbeOf(r)?.exchangeId, 'ex-2')
    assert.equal(postProbeMutationOf(r)?.exchangeId, 'ex-4', 'the restore after the readback')
  })

  test('trailing_write_tagless: a restore after every adjudicated slot fails closed', () => {
    const r = opened([
      ['GET', '/items/1', 'alice'],
      ['PUT', '/items/1', 'bob'],
      ['GET', '/items/1', 'alice'],
      ['PUT', '/items/1', 'alice'],
    ])
    assert.equal(postProbeMutationOf(r), null, 'no probe order before settlement')
    adjudicateRoundProbe(r, r.exchanges[1]!, [r.exchanges[0]!, r.exchanges[2]!])
    assert.equal(adjudicatedProbeMutationOf(r)?.exchangeId, 'ex-4')
  })

  test('an adjudicated slot write (a twin authority write) is evidence, never a laundering write', () => {
    const r = opened([
      ['PATCH', '/me', 'alice'],
      ['GET', '/admin', 'alice'],
      ['PATCH', '/me', 'pat'],
      ['GET', '/admin', 'pat'],
    ])
    adjudicateRoundProbe(r, r.exchanges[0]!, r.exchanges)
    assert.equal(adjudicatedProbeMutationOf(r), null)
  })
})

describe('ASJ-C1 P0: session-ending auto-reauth cutoff without a revocationEvent tag', () => {
  const lifecycle = roundSessionLifecycleOf(
    oracleModeContractsOf('temporal_revocation', 'same_surface_reuse'),
  )
  assert.equal(lifecycle.kind, 'session_ending')
  const reauth = (ex: readonly RecordedProveExchange[]) =>
    lifecycle.kind === 'session_ending' ? sessionEndingAutoReauth(lifecycle, ex).kind : 'n/a'

  test('tag-free: broker re-auth until the first post-read authenticated write, disabled after', () => {
    assert.equal(reauth(round([['GET', '/me', 'alice']])), 'broker')
    assert.equal(
      reauth(
        round([
          ['GET', '/me', 'alice'],
          ['POST', '/logout', 'alice'],
        ]),
      ),
      'disabled',
    )
  })

  test('a write before any authenticated read (setup) keeps re-auth', () => {
    assert.equal(
      reauth(
        round([
          ['POST', '/items', 'alice'],
          ['GET', '/me', 'anonymous'],
        ]),
      ),
      'broker',
    )
  })

  test('kovo.probe: the probe slot write is the cause', () => {
    assert.equal(
      reauth(
        round([
          ['GET', '/me', 'alice', 'beforeRead'],
          ['POST', '/logout', 'alice', 'probe'],
        ]),
      ),
      'disabled',
    )
  })
})

describe('form record fields may be null / undefined', () => {
  test('a null / undefined field is omitted on the wire, every other field kept', () => {
    const headers: Record<string, string> = {}
    const out = encodeRequestBody(
      { form: { 'user[_token]': null, skipped: undefined, name: 'n', tags: ['a', 'b'] } },
      headers,
      { binary: () => undefined, serializeJson: false },
    )
    assert.equal(out.body, 'name=n&tags=a&tags=b')
    assert.equal(headers['content-type'], 'application/x-www-form-urlencoded')
  })
})
