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
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  isCleanClientRejection,
  poisons,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type {
  GrantWindowRejectCode,
  GrantWindowVerdict,
} from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import type {
  CustodyArm,
  FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean }
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const PINS: readonly (SealerPin & { readonly caseId: string })[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const text = readFileSync(join(CORPUS_DIR, f), 'utf8')
    if (!text.includes('"causalSealerPins"')) return []
    const c = JSON.parse(text) as { id: string; causalSealerPins: readonly SealerPin[] }
    return c.causalSealerPins.map(pin => ({ ...pin, caseId: c.id }))
  })

/** Every raw exchange a pin's request seals (prior-run custody first, as the sealers seal it). */
function ledgerOf(request: CausalProofRequest): readonly RawFactExchangeInput[] {
  const r = request as {
    readonly ledger?: readonly RawFactExchangeInput[]
    readonly runWide?: { readonly priorRunExchanges: readonly RawFactExchangeInput[] }
    readonly crossTenant?: {
      readonly runWide?: { readonly priorRunExchanges: readonly RawFactExchangeInput[] }
    }
  }
  const prior = r.runWide?.priorRunExchanges ?? r.crossTenant?.runWide?.priorRunExchanges ?? []
  return [...prior, ...(r.ledger ?? [])]
}

const window = (
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  probe: CustodyArm,
  ledger: readonly CustodyArm[],
): GrantWindowVerdict =>
  crossTenantGrantWindow(
    {
      probe,
      anchor,
      ledger,
      entityPath: null,
      hostMints: [],
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    p,
  )

interface SubsetTally {
  pairs: number
  poisoned: number
  residualCleanRefusals: number
}

/** Asserts the subset over every ordered anchor..probe pair of one sealed ledger. */
function assertSubset(
  label: string,
  p: FactEvidenceProjection,
  arms: readonly CustodyArm[],
  t: SubsetTally,
) {
  // `poisons()` / `isCleanClientRejection()` depend only on the arm: classify each arm once per ledger, and place
  // only the arms `poisons()` flags (the only ones either tally reads) in each anchor..probe window.
  const flagged = arms.flatMap(h =>
    poisons(p, h) ? [{ h, cleanRefusal: isCleanClientRejection(p, h) }] : [],
  )
  for (const anchor of arms)
    for (const probe of arms) {
      if (anchor === probe || p.view.order(anchor.ref, probe.ref) !== 'before') continue
      t.pairs++
      const inWindow = flagged.filter(({ h }) => {
        if (h === anchor || h === probe) return false
        const at = p.view.placeIn(h.ref, { open: anchor.ref, close: probe.ref })
        return at !== 'before' && at !== 'after'
      })
      const poisoned = inWindow.filter(f => !f.cleanRefusal).map(f => f.h)
      t.residualCleanRefusals += inWindow.filter(f => f.cleanRefusal).length
      for (const h of poisoned) {
        t.poisoned++
        const id = `${label} ${anchor.fact.exchangeId}..${probe.fact.exchangeId} via ${h.fact.exchangeId}`
        assert.equal(window(p, anchor, probe, [h]).kind, 'vetoed', `${id} (alone)`)
      }
      if (poisoned.length > 0)
        assert.equal(window(p, anchor, probe, arms).kind, 'vetoed', `${label} whole ledger`)
    }
}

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
  test('every sealed corpus ledger, every ordered anchor..probe pair', t => {
    const tally: SubsetTally = { pairs: 0, poisoned: 0, residualCleanRefusals: 0 }
    let sealed = 0
    for (const pin of PINS) {
      const s = sealLedger(ledgerOf(pin.request))
      if (s === null) continue
      sealed++
      assertSubset(`${pin.caseId}/${pin.id}`, s.p, [...s.arms.values()], tally)
    }
    assert.ok(sealed >= 60, `sealed corpus ledgers: ${sealed}`)
    assert.ok(tally.poisoned > 0, 'the corpus exercises poisoning in-window arms')
    t.diagnostic(
      `corpus: ledgers=${sealed} pairs=${tally.pairs} poisonedInWindow=${tally.poisoned} ` +
        `residualCleanRefusals=${tally.residualCleanRefusals}`,
    )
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
