/**
 * @kernel
 * P2-2D-4a2 prereq: the `observational_quotient` causal adapter (`kernel/causal/adapters/observational-quotient-
 * adapter.ts`) and its six-arm host producer (`prove-query-diff-settlement.ts`). A host-minted six-arm round
 * (`base_1 < base_2 < t1 < f1 < f2 < t2`) confirms; the rejecting FP pin (an order-sensitive phrase lookup over
 * model-supplied operand words) rejects `operand_not_host_fresh`, and so do an unstable baseline, a missing / uncited /
 * unstamped arm and a truncated / contradicted request with typed misses. The producer reports one telemetry tag per
 * `query_differential` settlement beside the authoritative kernel verdict. All fixtures are synthetic (`app-a`).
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

describe('observational_quotient producer: query_differential round telemetry (loopback)', () => {
  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })
  const PREFIX = 'coding_prove.query_differential.observational_quotient.'

  /** Loopback `/rows?id=` that filters rows by the `a = b` predicate in `id` when `filters` (vulnerable twin). */
  async function loopback(filters: boolean): Promise<string> {
    const srv = createServer((req, res) => {
      const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = !filters || !eq || Number(eq[1]) === Number(eq[2])
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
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

  async function proveOn(filters: boolean, script = SCRIPT) {
    const rt = await createSeamScanRuntime({ target: await loopback(filters) })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script,
    })
    const tags = Object.entries(rt.counters()).filter(([k]) => k.startsWith(PREFIX))
    return { out, tags }
  }

  it('reports one tag per settlement beside the unchanged authoritative verdict (vulnerable + clean twin)', async () => {
    const vuln = await proveOn(true)
    assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
    assert.equal(vuln.tags.length, 1, JSON.stringify(vuln.tags))
    assert.ok(vuln.tags[0]![1] >= 1)
    // A single host-replayed baseline has no recorded repeat: the round is never credited.
    assert.equal(vuln.tags[0]![0], `${PREFIX}arm_missing`)
    const clean = await proveOn(false)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.equal(clean.tags.length, 1, JSON.stringify(clean.tags))
    assert.notEqual(clean.tags[0]![0], `${PREFIX}confirmed`)
  })

  it('a repeated recorded baseline becomes base_2: the round reaches the plane and operand rules', async () => {
    // Every ordering, decode, slot and response rule holds on the host-recorded six arms; the vulnerable round stops
    // only at the effect's 127-bit canary floor (a host `booleanPair` draw attests ~16.3 bits), never `confirmed`.
    const vuln = await proveOn(true, REPEATED_BASE)
    assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
    assert.deepEqual(
      vuln.tags.map(([k]) => k),
      [`${PREFIX}canary_entropy_too_narrow`],
    )
    const clean = await proveOn(false, REPEATED_BASE)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.deepEqual(
      clean.tags.map(([k]) => k),
      [`${PREFIX}false_arm_not_differs`],
    )
  })
})
