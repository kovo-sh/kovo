/**
 * @kernel
 * P2-2D-4a2 prereq: the `observational_quotient` causal adapter (`kernel/causal/adapters/observational-quotient-
 * adapter.ts`) and its six-arm host producer (`preparations/query-differential.ts`). A host-minted six-arm round
 * (`base_1 < base_2 < t1 < f1 < f2 < t2`) confirms; the rejecting FP pin (an order-sensitive phrase lookup over
 * model-supplied operand words) rejects `operand_not_host_fresh`, and so do an unstable baseline, a missing / uncited /
 * unstamped arm and a truncated / contradicted request with typed misses. The producer's settled round is the one
 * authoritative `query_differential` verdict (one telemetry tag per settlement); a round that never repeated its baseline is
 * host-replayed as a full fresh six-arm window (`replayHostSixArmWindow`). HTTP boolean-pair operands (numeric, 64-bit
 * safe) clear the plane's 16-bit round floor (the 127-bit floor binds `db_wire_ast` digests), and a volatile request-id
 * / timestamp is projected out as repeat-drift Noise; a clean twin whose true / false arms differ only inside Noise
 * rejects `ambiguous_*`. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import type {
  OrderEpochId,
  SensorFactEnvelope,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  settleObservationalQuotientRound,
  type ObservationalQuotientRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  ObservationalQuotientResult,
  QuotientArmName,
  QuotientCanary,
  RoundCanaries,
} from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  replayHostSixArmWindow,
  type QueryDiffReplayContext,
} from '../src/server/verify/coding-prove/prove-query-diff-replays.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Draft<T> = T extends string | number | boolean | bigint | null
  ? T
  : { -readonly [K in keyof T]: Draft<T[K]> }
type Round = Draft<ObservationalQuotientRound>

const EPOCH = 'epoch-2d4a2' as OrderEpochId
const CASE = 'r305-p2-2d4a2-oq-adapter-fp'
const ID: Record<QuotientArmName, string> = {
  base_1: 'b1',
  base_2: 'b2',
  true_1: 't1',
  false_1: 'f1',
  true_2: 't2',
  false_2: 'f2',
}
const NAMES = Object.keys(ID) as QuotientArmName[]

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly body: string
}
interface Pin {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
}
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as Pin

const MODEL: QuotientCanary = { kind: 'model_supplied' }
const minted = (value: string): QuotientCanary => ({ kind: 'host_minted', value, entropyBits: 128 })
/** Synthetic fresh host-minted words (no stored phrase carries them): the vulnerable twin's operands. */
const FRESH = { round_1: 'k3qz7v m9xw2p', round_2: 'r4ty8n s6dq1j' } as const

/** A sealed round from send-ordered exchanges (array index = host order; one `URL` decode per request). */
function sealedRound(exchanges: readonly PinExchange[], canaries: RoundCanaries): Round {
  const order = exchanges.map(e => e.id)
  return {
    ledger: exchanges.map(e => {
      const url = new URL(e.pathAndQuery, 'http://app-a.test')
      const at = 2 * order.indexOf(e.id) + 1
      return {
        exchangeId: e.id,
        stamp: { kind: 'stamped', span: { orderEpochId: EPOCH, startOrder: at, endOrder: at + 1 } },
        request: {
          kind: 'decoded',
          method: e.method,
          route: url.pathname,
          operation: '',
          leaves: [...url.searchParams].map(([path, value]) => ({ path, value })),
        },
        response: { kind: 'whole', status: e.status, text: e.body },
      }
    }),
    probe: 'f2',
    slot: 'q',
    arms: Object.fromEntries(
      NAMES.map(n => [n, { kind: 'observed', arm: ID[n] }]),
    ) as Round['arms'],
    plane: { kind: 'http_abba', operandCanaries: { ...canaries } },
  }
}

/** The pin's exchanges with each arm's operand words replaced by fresh host-minted ones (vulnerable twin). */
function vulnerableTwin(): Round {
  const q = (words: string) => `/api/v1/tags/check?q=${encodeURIComponent(`lamp ${words}`)}`
  const flip = (w: string) => w.split(' ').reverse().join(' ')
  const query: Record<string, string> = {
    b1: '/api/v1/tags/check?q=lamp',
    b2: '/api/v1/tags/check?q=lamp',
    t1: q(FRESH.round_1),
    f1: q(flip(FRESH.round_1)),
    f2: q(flip(FRESH.round_2)),
    t2: q(FRESH.round_2),
  }
  const exchanges = pin.exchanges.map(e => ({ ...e, pathAndQuery: query[e.id]! }))
  return sealedRound(exchanges, { round_1: minted(FRESH.round_1), round_2: minted(FRESH.round_2) })
}

const settle = (r: Round): ObservationalQuotientResult => settleObservationalQuotientRound(r)
const reason = (r: ObservationalQuotientResult): string =>
  r.ok ? 'confirmed' : r.unsat.reason.split(':', 1)[0]!
const edit = (mutate: (r: Round) => void, from = vulnerableTwin): Round => {
  const r = from()
  mutate(r)
  return r
}
const arm = (r: Round, id: string) => r.ledger.find(a => a.exchangeId === id)!

describe('observational_quotient adapter: six-arm host round', () => {
  it('a host-minted six-arm round confirms (vulnerable twin)', () => {
    const out = settle(vulnerableTwin())
    assert.equal(reason(out), 'confirmed')
  })

  it('R3-05 FP pin: model-supplied operands reject operand_not_host_fresh (pin expects confirmed=false)', () => {
    assert.equal(pin.id, CASE)
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(pin.covers.files, [
      'src/server/kernel/causal/adapters/observational-quotient-adapter.ts',
    ])
    const out = settle(sealedRound(pin.exchanges, { round_1: MODEL, round_2: MODEL }))
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.equal(out.unsat.reason, 'operand_not_host_fresh')
    assert.equal(out.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(out.unsat.nextMove, 'witness_dimension_control')
    // One model-supplied round is enough: freshness is per round.
    const half = sealedRound(pin.exchanges, { round_1: minted(FRESH.round_1), round_2: MODEL })
    assert.equal(reason(settle(half)), 'operand_not_host_fresh')
  })

  it('order-sensitive search clean twin: host canaries the arms never carry reject (effect freshness)', () => {
    const out = settle(
      sealedRound(pin.exchanges, {
        round_1: minted(FRESH.round_1),
        round_2: minted(FRESH.round_2),
      }),
    )
    assert.equal(reason(out), 'operand_not_host_fresh')
  })

  it('unstable baseline: repeated baselines that differ reject ambiguous_baseline_volatile', () => {
    const r = edit(x => {
      const b2 = arm(x, 'b2')
      b2.response = { kind: 'whole', status: 200, text: '{"match":true,"bucket":2}' }
    })
    assert.equal(reason(settle(r)), 'ambiguous_baseline_volatile')
  })

  it('citation custody: missing, uncited and duplicated arms reject causal_spec_malformed', () => {
    for (const name of NAMES) {
      const r = edit(x => void (x.arms[name] = { kind: 'missing' }))
      const out = settle(r)
      assert.equal(out.ok, false)
      if (out.ok) continue
      assert.equal(out.unsat.reason, `arm_missing:${name}`)
      assert.equal(out.rejectCode, 'causal_spec_malformed')
    }
    const uncited = edit(x => void (x.arms.base_2 = { kind: 'observed', arm: 'never-sealed' }))
    assert.equal(reason(settle(uncited)), 'arm_uncited')
    const dup = edit(x => void x.ledger.push({ ...arm(x, 't1') }))
    assert.equal(reason(settle(dup)), 'ledger_duplicate')
    // Two arm names citing one exchange: the effect's duplicate guard.
    const shared = edit(x => void (x.arms.base_2 = { kind: 'observed', arm: 'b1' }))
    assert.equal(reason(settle(shared)), 'duplicate_exchange')
  })

  it('clock custody: an unstamped arm and an unordered round reject causal_boundary_uncontrolled', () => {
    const unstamped = edit(x => void (arm(x, 't2').stamp = { kind: 'unstamped' }))
    const out = settle(unstamped)
    assert.equal(out.ok ? 'confirmed' : out.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(reason(out), 'arm_unstamped')
    // ABAB (t1 < f1 < t2 < f2) is not nested.
    const abab = edit(x => {
      const [t2, f2] = [arm(x, 't2'), arm(x, 'f2')]
      ;[t2.stamp, f2.stamp] = [f2.stamp, t2.stamp]
    })
    assert.equal(reason(settle(abab)), 'arms_not_ordered')
  })

  it('request plane: a truncated or contradicted arm request fails closed', () => {
    const truncated = edit(x => void (arm(x, 'f1').request = { kind: 'truncated' }))
    assert.equal(reason(settle(truncated)), 'request_truncated')
    const contradicted = edit(x => void (arm(x, 'b2').request = { kind: 'contradicted' }))
    assert.equal(reason(settle(contradicted)), 'request_contradicted')
    // Contradiction outranks truncation (one reading is never chosen).
    const both = edit(x => {
      arm(x, 't1').request = { kind: 'truncated' }
      arm(x, 't2').request = { kind: 'contradicted' }
    })
    assert.equal(reason(settle(both)), 'request_contradicted')
  })

  it('operand custody covers every plane: a model-supplied wire canary rejects operand_not_host_fresh', () => {
    const envelope = {
      orderEpochId: EPOCH,
      status: 'complete',
      records: [],
    } as unknown as SensorFactEnvelope
    const wire = edit(x => {
      x.plane = {
        kind: 'db_wire_ast_diff',
        epoch: EPOCH,
        envelope,
        canaries: {
          true_1: minted('a'.repeat(32)),
          false_1: MODEL,
          true_2: minted('b'.repeat(32)),
          false_2: minted('c'.repeat(32)),
        },
      } as Round['plane']
    })
    assert.equal(reason(settle(wire)), 'operand_not_host_fresh')
  })

  it('pure: the same round always settles to the same result', () => {
    const r = vulnerableTwin()
    assert.deepEqual(settle(r), settle(r))
    assert.deepEqual(
      settle(sealedRound(pin.exchanges, { round_1: MODEL, round_2: MODEL })),
      settle(sealedRound(pin.exchanges, { round_1: MODEL, round_2: MODEL })),
    )
  })
})

/** Host `booleanPair` operands (`a=a AND b=b` / `a=b AND b=a`, four-digit draws); the canary is the draw's words. */
const DRAWS = { round_1: ['4537', '4637'], round_2: ['7102', '7802'] } as const
const DRAW_BITS = Math.log2(9 * 10 * 9 * 100)
const pair = ([x, y]: readonly string[], equal: boolean) =>
  equal ? `1 AND ${x}=${x} AND ${y}=${y}` : `1 AND ${x}=${y} AND ${y}=${x}`
const drawCanary = (r: keyof typeof DRAWS): QuotientCanary => ({
  kind: 'host_minted',
  value: DRAWS[r].join(' '),
  entropyBits: DRAW_BITS,
})
/** Six send-ordered boolean-pair arms; each response carries its own request id and timestamp (volatile fields). */
function booleanPairRound(rows: (id: string) => string, canaries?: RoundCanaries): Round {
  const slot: Record<string, string> = {
    b1: '1',
    b2: '1',
    t1: pair(DRAWS.round_1, true),
    f1: pair(DRAWS.round_1, false),
    f2: pair(DRAWS.round_2, false),
    t2: pair(DRAWS.round_2, true),
  }
  const exchanges = Object.keys(slot).map((id, k) => ({
    id,
    method: 'GET',
    pathAndQuery: `/api/v1/rows?q=${encodeURIComponent(slot[id]!)}`,
    status: 200,
    body: `{"rows":${rows(id)},"requestId":"rq${7 * k + 3}z","ts":${1_700_000_000 + 37 * k}}`,
  }))
  return sealedRound(
    exchanges,
    canaries ?? { round_1: drawCanary('round_1'), round_2: drawCanary('round_2') },
  )
}
const FILTERED = (id: string) => (id.startsWith('f') ? '[]' : '[{"id":1,"label":"alpha"}]')

describe('observational_quotient adapter: HTTP boolean-pair operands and repeat-drift Noise', () => {
  it('(a) 64-bit-safe boolean-pair TP: request-id / timestamp drift is projected out, the round confirms', () => {
    const r = booleanPairRound(FILTERED)
    assert.ok(DRAW_BITS < 127 && Number.isSafeInteger(Number(DRAWS.round_2[1])))
    assert.equal(reason(settle(r)), 'confirmed')
  })

  it('(b) volatile-only clean twin: every true / false difference lies in Noise, rejects ambiguous', () => {
    const out = settle(booleanPairRound(() => '[{"id":1,"label":"alpha"}]'))
    assert.equal(out.ok ? 'confirmed' : out.rejectCode, 'causal_effect_unwitnessed')
    assert.equal(reason(out), 'ambiguous_baseline_volatile')
    // Stable baselines, volatile arms only: still ambiguous, never differs.
    const armsOnly = edit(
      x => {
        for (const id of ['b1', 'b2'])
          arm(x, id).response = { kind: 'whole', status: 200, text: '{"rows":[],"nonce":"n0"}' }
        for (const id of ['t1', 'f1', 'f2', 't2'])
          arm(x, id).response = { kind: 'whole', status: 200, text: `{"rows":[],"nonce":"n${id}"}` }
      },
      () => booleanPairRound(FILTERED),
    )
    assert.equal(reason(settle(armsOnly)), 'ambiguous_repeat_volatile')
    // Identical responses on every arm: no difference at all.
    const same = edit(
      x => {
        for (const a of x.ledger) a.response = { kind: 'whole', status: 200, text: '{"rows":[]}' }
      },
      () => booleanPairRound(FILTERED),
    )
    assert.equal(reason(settle(same)), 'false_arm_not_differs')
  })

  it('(c) model-supplied, cross-round duplicate or repeated operands reject', () => {
    const model = booleanPairRound(FILTERED, { round_1: drawCanary('round_1'), round_2: MODEL })
    assert.equal(reason(settle(model)), 'operand_not_host_fresh')
    // Both rounds cite one draw's canary: not pairwise-fresh.
    const dup = booleanPairRound(FILTERED, {
      round_1: drawCanary('round_1'),
      round_2: drawCanary('round_1'),
    })
    assert.equal(reason(settle(dup)), 'operand_not_host_fresh')
    // The second round repeats the first round's operands verbatim.
    const repeated = edit(
      x => {
        const req = (id: string) =>
          arm(x, id).request as Extract<Round['ledger'][number]['request'], { kind: 'decoded' }>
        req('t2').leaves = req('t1').leaves.map(l => ({ ...l }))
        req('f2').leaves = req('f1').leaves.map(l => ({ ...l }))
      },
      () => booleanPairRound(FILTERED),
    )
    assert.equal(reason(settle(repeated)), 'same_request_repeats')
    // A round canary below the 16-bit boolean-pair floor.
    const narrow = booleanPairRound(FILTERED, {
      round_1: { ...drawCanary('round_1'), entropyBits: 15 } as QuotientCanary,
      round_2: drawCanary('round_2'),
    })
    assert.equal(reason(settle(narrow)), 'canary_entropy_too_narrow')
  })

  it('(d) db_wire_ast digests keep the 127-bit floor: a narrower host-minted canary rejects', () => {
    const envelope = {
      orderEpochId: EPOCH,
      status: 'complete',
      records: [],
    } as unknown as SensorFactEnvelope
    for (const bits of [DRAW_BITS, 64, 126.9]) {
      const wire = edit(x => {
        x.plane = {
          kind: 'db_wire_ast_diff',
          epoch: EPOCH,
          envelope,
          canaries: {
            true_1: { kind: 'host_minted', value: 'a'.repeat(32), entropyBits: bits },
            false_1: minted('b'.repeat(32)),
            true_2: minted('c'.repeat(32)),
            false_2: minted('d'.repeat(32)),
          },
        } as Round['plane']
      })
      const out = settle(wire)
      assert.equal(reason(out), 'canary_entropy_too_narrow')
      assert.equal(out.ok ? 'confirmed' : out.rejectCode, 'causal_spec_malformed')
    }
  })
})

describe('observational_quotient producer: query_differential round telemetry (loopback)', () => {
  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })
  const PREFIX = 'coding_prove.query_differential.observational_quotient.'

  type Twin = 'vulnerable' | 'clean' | 'volatile'
  /**
   * Loopback `/rows?id=` (every received `id` logged in order): `vulnerable` filters rows by the `a = b` predicate in
   * `id`, `clean` ignores it, `volatile` filters but stamps every response with a per-request nonce (unstable baseline).
   */
  async function loopback(twin: Twin, seen: string[] = []): Promise<string> {
    const srv = createServer((req, res) => {
      const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
      seen.push(raw)
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = twin === 'clean' || !eq || Number(eq[1]) === Number(eq[2])
      const rows = matches ? [{ id: 1, label: 'alpha-record' }] : []
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(twin === 'volatile' ? { rows, nonce: seen.length } : { rows }))
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    disposers.push(
      () =>
        new Promise<void>(resolve => {
          srv.closeAllConnections()
          srv.close(() => resolve())
        }),
    )
    return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  }
  const SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
  `

  /** The baseline sent twice before the arms: the producer cites the recorded repeat as `base_2`. */
  const REPEATED_BASE = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base) });
    kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base) }) });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
  `

  async function proveOn(twin: Twin, script = SCRIPT, seen: string[] = []) {
    const rt = await createSeamScanRuntime({ target: await loopback(twin, seen) })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script,
    })
    const counters = rt.counters()
    const tags = Object.entries(counters).filter(([k]) => k.startsWith(PREFIX))
    const settlements = tags.reduce((n, [, c]) => n + c, 0)
    return {
      out,
      tags,
      settlements,
      windows: counters['coding_prove.query_diff.six_arm_replay'] ?? 0,
    }
  }

  it('no recorded baseline repeat: the host replays a fresh six-arm window base_1 < base_2 < t1 < f1 < f2 < t2', async () => {
    const seen: string[] = []
    const vuln = await proveOn('vulnerable', SCRIPT, seen)
    assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
    // One fresh window per settlement (a confirmed round settles again on the host's reproduce round).
    assert.equal(vuln.windows, vuln.settlements)
    // Every ordering, baseline, decode, slot, response and operand rule holds on the host-replayed window: a host
    // `booleanPair` draw (~16.3 bits, 64-bit-safe numeric operands) clears the HTTP plane's round floor.
    assert.deepEqual(
      vuln.tags.map(([k]) => k),
      [`${PREFIX}confirmed`],
    )
    const [b1, b2, t1, f1, f2, t2] = seen.slice(-6)
    assert.equal(b1, b2)
    const evaluates = (v: string) => {
      const eq = /(\d+)\s*=\s*(\d+)/.exec(v)
      return eq !== null && Number(eq[1]) === Number(eq[2])
    }
    assert.deepEqual([t1, f1, f2, t2].map(evaluates), [true, false, false, true])
    // Freshly host-minted operands: four distinct arms, none ever sent before the window.
    const arms = [t1!, f1!, f2!, t2!]
    assert.equal(new Set([b1, ...arms]).size, 5)
    for (const a of arms) assert.equal(seen.slice(0, -6).includes(a), false, a)
  })

  it('clean twin never confirms (0 FP); a genuine filter stamped with a per-request nonce confirms modulo Noise', async () => {
    const clean = await proveOn('clean')
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.equal(clean.windows, clean.settlements)
    assert.deepEqual(
      clean.tags.map(([k]) => k),
      [`${PREFIX}false_arm_not_differs`],
    )
    const volatile = await proveOn('volatile')
    // The volatile twin genuinely filters; its per-request nonce drifts between every same-request repeat, so it is
    // Noise and the row difference outside it is the witness.
    assert.equal(volatile.windows, volatile.settlements)
    assert.deepEqual(
      volatile.tags.map(([k]) => k),
      [`${PREFIX}confirmed`],
    )
  })

  it('a repeated recorded baseline becomes base_2: the round reaches the plane and operand rules', async () => {
    // Every ordering, decode, slot, response and operand rule holds on the host-recorded six arms.
    const vuln = await proveOn('vulnerable', REPEATED_BASE)
    assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
    assert.deepEqual(
      vuln.tags.map(([k]) => k),
      [`${PREFIX}confirmed`],
    )
    // The recorded window is sealed as-is: the host never replays a window the round already holds.
    assert.equal(vuln.windows, 0)
    const clean = await proveOn('clean', REPEATED_BASE)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.deepEqual(
      clean.tags.map(([k]) => k),
      [`${PREFIX}false_arm_not_differs`],
    )
  })
})

describe('replayHostSixArmWindow: host choreography (unit)', () => {
  const exchange = (id: string, handles: readonly string[]): RecordedProveExchange =>
    ({ exchangeId: id, seq: 0, usedHandles: handles }) as unknown as RecordedProveExchange
  function harness(state: Partial<RoundState>) {
    const sent: Array<{ src: string; swaps: ReadonlyMap<string, string> }> = []
    const full = { booleanPairs: [], booleanOperands: [], mints: new Map(), ...state } as RoundState
    const ctx: QueryDiffReplayContext = {
      core: { runId: 'run-6arm' } as unknown as ProveHostCore,
      state: full,
      input: { oracle: 'query_differential', mode: 'sqli_boolean', script: '' },
      usedPlaintexts: new Set(),
      trueEx: exchange('t', []),
      falseEx: exchange('f', []),
      replay: async (src, swaps) => {
        sent.push({ src: src.exchangeId, swaps: new Map(swaps) })
        return exchange(`r${sent.length}`, [])
      },
    }
    return { ctx, sent, state: full }
  }

  it('arms carrying no host mint record are refused operand_not_host_fresh before any send', async () => {
    const { ctx, sent } = harness({})
    const out = await replayHostSixArmWindow(
      ctx,
      exchange('b', []),
      exchange('t', ['model-literal']),
      exchange('f', ['model-literal']),
    )
    assert.deepEqual(out, { kind: 'refused', reason: 'operand_not_host_fresh' })
    assert.deepEqual(sent, [])
  })

  it('booleanOperands arms: two fresh records, sent base base t f f t with only the minted handles swapped', async () => {
    const prev = {
      challengeId: 'bo_prev',
      aHandle: 'hA',
      bEqualHandle: 'hEq',
      bUnequalHandle: 'hNe',
      format: 'alphanumeric',
      aValue: 'x.y',
      bEqualValue: 'x.y',
      bUnequalValue: 'y.x',
      entropyBits: 64,
    } as const
    const { ctx, sent, state } = harness({ booleanOperands: [prev] })
    const out = await replayHostSixArmWindow(
      ctx,
      exchange('b', []),
      exchange('t', ['hA', 'hEq']),
      exchange('f', ['hA', 'hNe']),
    )
    assert.equal(out.kind, 'replayed')
    if (out.kind !== 'replayed') return
    assert.deepEqual(
      [out.window.base_1, out.window.base_2, out.window.true_1, out.window.false_1].map(
        e => e.exchangeId,
      ),
      ['r1', 'r2', 'r3', 'r4'],
    )
    assert.deepEqual([out.window.false_2.exchangeId, out.window.true_2.exchangeId], ['r5', 'r6'])
    assert.deepEqual(
      sent.map(x => x.src),
      ['b', 'b', 't', 'f', 'f', 't'],
    )
    assert.equal(sent[0]!.swaps.size + sent[1]!.swaps.size, 0)
    const [p1, p2] = state.booleanOperands.slice(1)
    assert.ok(p1 && p2 && state.booleanOperands.length === 3)
    assert.deepEqual(
      [...sent[2]!.swaps],
      [
        ['hA', p1.aHandle],
        ['hEq', p1.bEqualHandle],
      ],
    )
    assert.deepEqual(
      [...sent[3]!.swaps],
      [
        ['hA', p1.aHandle],
        ['hNe', p1.bUnequalHandle],
      ],
    )
    assert.deepEqual(
      [...sent[4]!.swaps],
      [
        ['hA', p2.aHandle],
        ['hNe', p2.bUnequalHandle],
      ],
    )
    assert.deepEqual(
      [...sent[5]!.swaps],
      [
        ['hA', p2.aHandle],
        ['hEq', p2.bEqualHandle],
      ],
    )
    assert.notEqual(p1.aValue, p2.aValue)
  })
})
