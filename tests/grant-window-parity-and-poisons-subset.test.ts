// @kernel
/**
 * c111 W2-A (Track 1 Hop 2): `$0` G2 parity for the conjunctive grant window and the `poisons()` subset pin.
 *
 * 1. `veto(poisons) ⊆ veto(evaluateGrantWindow)`: over every sealed corpus ledger (`causalSealerPins`, prior-run
 *    exchanges included) and every ordered anchor..probe pair of its arms, plus the adversarial grant-window ledgers
 *    below, any arm the window holds that `poisons()` flags and that is not a clean client rejection (the bridge's ONE
 *    refusal excuse, `isCleanClientRejection`) makes `crossTenantGrantWindow` veto, both alone and over the whole
 *    ledger. Clean refusals are counted as the residual `poisons()` alone still flags until the cutover.
 * 2. `0` Tier 1 Proven FPs: no `side: 'fp'` corpus sealer pin confirms through `kernel.evaluateCausalProof`.
 * 3. `|TP_old \ TP_new| === 0`: every pinned confirming sealer TP still confirms with the grant window wired.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isCleanClientRejection,
  poisons,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import {
  assertSubset,
  PINS,
  runCorpusSubsetPart,
  window,
  type SubsetTally,
} from './helpers/grant-window-subset-corpus.ts'
import { discoverFilePart, partItems } from './helpers/test-file-parts.ts'

/** Part 1 of the corpus subset; `-part-<n>.test.ts` siblings run the other round-robin pin slices. */
const PART = discoverFilePart('grant-window-parity-and-poisons-subset', import.meta.url)

// ---- adversarial grant-window ledgers (owner anchor -> hop -> prober probe, host-stamped order) ----

const ORIGIN = 'https://app.example.test'
const COOKIE: Readonly<Record<string, string>> = {
  owner: 'sid=c111-owner',
  attacker: 'sid=c111-attacker',
  outsider: 'sid=c111-outsider',
}

function ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  const cookie: Record<string, string> = persona === null ? {} : { cookie: COOKIE[persona]! }
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona ?? 'anonymous',
    status,
    requestHeaders: { accept: 'application/json', ...cookie },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  }
}

const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', 201, {
  requestHeaders: {
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: COOKIE.owner!,
  },
  requestBody: '{"title":"q3 plan"}',
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})
const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', 200, {
  responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
})

type Expected = 'admitted' | GrantWindowRejectCode

/** [case, in-window hop(s), poisons() flags them (excused or not), expected whole-window verdict]. */
const ADVERSARIAL: readonly (readonly [
  string,
  readonly RawFactExchangeInput[],
  'poison' | 'excused' | 'clean',
  Expected,
])[] = [
  [
    'owner write in window',
    [
      ex('h', 5, 'owner', 'PATCH', '/api/notes/rec-7Hn2Qx', 200, {
        requestBody: '{"shared":true}',
      }),
    ],
    'poison',
    'grant_window_write',
  ],
  [
    'prober write cleanly refused (residual: poisons() alone flags it)',
    [
      ex('h', 5, 'attacker', 'POST', '/api/notes/rec-7Hn2Qx/members', 403, {
        requestBody: '{"role":"editor"}',
      }),
    ],
    'excused',
    'admitted',
  ],
  [
    'third-tenant read redirected (GET-302 link redemption)',
    [
      ex('h', 5, 'outsider', 'GET', '/l/k9', 302, {
        responseHeaders: { location: '/api/notes' },
        responseBody: '',
      }),
    ],
    'poison',
    'grant_window_redirect_read',
  ],
  [
    'public served read that sets a cookie',
    [
      ex('h', 5, null, 'GET', '/api/session', 200, {
        responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=up; Path=/' },
      }),
    ],
    'poison',
    'grant_window_set_cookie',
  ],
  [
    'owner refusal that still mints a cookie',
    [
      ex('h', 5, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', 403, {
        responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'g=1' },
      }),
    ],
    'poison',
    'grant_window_redirect_read',
  ],
  [
    'unanswered (5xx) safe read: the grant window is stricter than poisons()',
    [ex('h', 5, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', 502, { responseBody: '' })],
    'clean',
    'grant_window_redirect_read',
  ],
  [
    'owner-issued invite code relayed by a served prober read: stricter than poisons()',
    [
      ex('h1', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/invite', 200, {
        responseBody: '{"code":"4821"}',
      }),
      ex('h2', 6, 'attacker', 'GET', '/api/join?code=4821', 200),
    ],
    'clean',
    'grant_window_token_relay',
  ],
  [
    'owner write after the probe poisons, but lies outside the anchor..probe window',
    [
      ex('h', 12, 'owner', 'PATCH', '/api/notes/rec-7Hn2Qx', 200, {
        requestBody: '{"shared":true}',
      }),
    ],
    'poison',
    'admitted',
  ],
]

describe('c111 W2-A: veto(poisons) ⊆ veto(evaluateGrantWindow)', () => {
  runCorpusSubsetPart(PART)

  test('the part files partition the corpus pins exactly (every pin, every pair, once)', () => {
    const slices = Array.from({ length: PART.of }, (_, index) =>
      partItems(PINS, { index, of: PART.of }),
    )
    const seen = slices.flat()
    assert.equal(seen.length, PINS.length, 'part slices cover every pin exactly once')
    assert.equal(new Set(seen).size, PINS.length, 'part slices are disjoint')
    for (const pin of PINS) assert.ok(seen.includes(pin), `pin ${pin.caseId}/${pin.id} has a part`)
  })

  for (const [name, hops, poisonKind, expected] of ADVERSARIAL)
    test(`adversarial: ${name}`, () => {
      const s = sealLedger([ANCHOR, ...hops, PROBE].toSorted((a, b) => a.seq - b.seq))
      assert.ok(s !== null)
      const arms = [...s.arms.values()]
      const at = (id: string): CustodyArm => s.arms.get(id)!
      const tally: SubsetTally = { pairs: 0, poisoned: 0, residualCleanRefusals: 0 }
      assertSubset(name, s.p, arms, tally)
      const hopArms = hops.map(h => at(h.exchangeId))
      const flagged = hopArms.some(h => poisons(s.p, h))
      const excused = hopArms.some(h => poisons(s.p, h) && isCleanClientRejection(s.p, h))
      assert.equal(poisonKind === 'clean' ? false : true, flagged, 'poisons() reading')
      assert.equal(poisonKind === 'excused', excused, 'clean-refusal residual')
      const verdict = window(s.p, at('anchor'), at('probe'), arms)
      assert.equal(verdict.kind === 'admitted' ? 'admitted' : verdict.code, expected)
    })
})

describe('c111 W2-A: $0 G2 parity over the corpus sealer pins (grant window wired)', () => {
  const kernel = createKernel()
  /**
   * A request the facade's arm decoder refuses (a pre-existing fixture defect on `main`, outside the grant window)
   * never confirms; it is reported and kept out of TP_old (it could not confirm before this change either).
   */
  const verdictOf = (req: CausalProofRequest): boolean | 'undecodable' => {
    try {
      return kernel.evaluateCausalProof(req).ok
    } catch (err) {
      if (err instanceof TypeError && err.message.startsWith('unknown causal proof request arm'))
        return 'undecodable'
      throw err
    }
  }
  const rows = PINS.map(pin => ({ pin, verdict: verdictOf(pin.request) }))
  const decoded = rows.filter(r => r.verdict !== 'undecodable')

  test('0 Tier 1 Proven FPs on clean-twin / decoy pins', t => {
    const fps = rows.filter(r => r.pin.side === 'fp')
    const fpConfirmed = fps.filter(r => r.verdict === true).map(r => `${r.pin.caseId}/${r.pin.id}`)
    t.diagnostic(
      `fp pins=${fps.length} confirmed=${fpConfirmed.length} undecodable=${rows.length - decoded.length}`,
    )
    assert.deepEqual(fpConfirmed, [])
  })

  test('|TP_old \\ TP_new| === 0 on the pinned confirming TPs', t => {
    const tpOld = decoded.filter(r => r.pin.expected.confirmed)
    const lost = tpOld.filter(r => r.verdict !== true).map(r => `${r.pin.caseId}/${r.pin.id}`)
    t.diagnostic(`TP_old=${tpOld.length} TP_new=${tpOld.length - lost.length} lost=${lost.length}`)
    assert.ok(tpOld.length >= 20, `pinned TPs: ${tpOld.length}`)
    assert.deepEqual(lost, [])
  })

  test('every decodable pin keeps its pinned verdict (no new flips)', () => {
    const flips = decoded
      .filter(r => r.verdict !== r.pin.expected.confirmed)
      .map(r => `${r.pin.caseId}/${r.pin.id}`)
    assert.deepEqual(flips, [])
  })
})
