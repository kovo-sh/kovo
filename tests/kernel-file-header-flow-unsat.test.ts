// @kernel @fixes C85-W1-K3A-ORACLES-UNSAT
/**
 * C85-W1-K3A: `file-boundary`, `header-contract` and `flow-canary` carry the frozen `Before` `ObligationUnsat` diff
 * whole onto the reject it causes (`verdict.obligation`), verdict-neutral: the confirmation, reason code and evidence
 * are unchanged, a confirm never carries a diff, and a reject resting on anything other than an unmet host-order leg
 * carries none. `field-scope-rls` carries no diff (pmr-e02a2d2ee3de): its verdict has no production reader (R1).
 *
 * Pinned corpus case: `tests/parity/corpus/r305-c85-w1-k3a-unsat-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
} from '../src/server/kernel/oracles/flow-canary.ts'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c85-w1-k3a-unsat-fp'
const readCorpus = (id: string): unknown =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'))
const ORACLES = ['field-scope-rls', 'file-boundary', 'flow-canary', 'header-contract'].map(
  f => `src/server/kernel/oracles/${f}.ts`,
)

/** The diff fields every reject pins: one leaf code, its cause, the cited arms and the re-witness move. */
interface UnsatShape {
  readonly code: string
  readonly causeKind: 'not_before' | 'arm_unsealed'
  readonly relation?: string
  readonly exchangeIds: readonly string[]
  readonly nextMove: string
}
interface Diagnosed {
  readonly confirmed: boolean
  readonly obligation?: {
    readonly ok: false
    readonly code: string
    readonly cause: { readonly kind: string; readonly relation?: string }
    readonly citations: { readonly exchangeIds: readonly string[]; readonly scope?: string }
    readonly nextMove: string
    readonly edit: { readonly path: readonly number[] }
    readonly core: readonly string[]
  }
}
function assertUnsat(v: Diagnosed, want: UnsatShape | null, label: string): void {
  if (want === null) {
    assert.equal(Object.hasOwn(v, 'obligation'), false, `${label}: no diff`)
    return
  }
  assert.equal(v.confirmed, false, `${label}: a diff only rides a reject`)
  const o = v.obligation
  assert.ok(o, `${label}: carries the Before diff`)
  assert.equal(o.ok, false)
  assert.equal(o.code, want.code, label)
  assert.equal(o.cause.kind, want.causeKind, label)
  if (want.relation !== undefined) assert.equal(o.cause.relation, want.relation, label)
  assert.deepEqual(o.citations.exchangeIds, want.exchangeIds, label)
  assert.equal(o.citations.scope, 'in_window', label)
  assert.equal(o.nextMove, want.nextMove, label)
  assert.deepEqual(o.edit.path, [], `${label}: a single-leaf spec`)
  assert.deepEqual(o.core, [want.code], label)
  for (const part of [o, o.citations, o.citations.exchangeIds, o.edit, o.core])
    assert.ok(Object.isFrozen(part), `${label}: frozen diff`)
}
const notBefore = (code: string, ids: readonly string[], relation: string): UnsatShape => ({
  code,
  causeKind: 'not_before',
  relation,
  exchangeIds: ids,
  nextMove: 'sequence_arms',
})

/** JSON `witness` handles -> host-sealed exchanges; `attested` records -> host-attested sentinels / snapshots. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Record<string, unknown>
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hostObjects(x)]))
}

interface FileBoundaryPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: {
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly detail?: string
    readonly obligation: UnsatShape | null
  }
  readonly input: unknown
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly FileBoundaryPin[]
}
const pinCase = readCorpus(CASE_ID) as PinCase
/** R3-05 independent review pin: the diff names the FIRST unmet leg in declared order; verdicts never relax. */
const REVIEW_CASE_ID = 'r305-c85-w1-k3a-review-first-unmet-leg-fp'
const reviewCase = readCorpus(REVIEW_CASE_ID) as PinCase

describe('C85-W1-K3A Before ObligationUnsat on oracle rejects (@kernel)', () => {
  it('the corpus case is a rejecting FP pin covering all four oracles', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.deepEqual([...pinCase.covers.files].sort(), ORACLES)
    assert.ok(pinCase.kernelPins.some(p => p.side === 'tp'))
    assert.ok(pinCase.kernelPins.filter(p => p.side === 'fp').length >= 4)
  })

  it('the R3-05 review case is a rejecting FP pin covering all four oracles', () => {
    assert.equal(reviewCase.id, REVIEW_CASE_ID)
    assert.equal(reviewCase.side, 'fp')
    assert.equal(reviewCase.expected.confirmed, false)
    assert.deepEqual([...reviewCase.covers.files].sort(), ORACLES)
    assert.ok(reviewCase.kernelPins.some(p => p.side === 'tp'))
    assert.ok(reviewCase.kernelPins.filter(p => p.side === 'fp').length >= 3)
  })

  for (const p of [...pinCase.kernelPins, ...reviewCase.kernelPins]) {
    it(`file-boundary ${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateFileBoundaryOracle(
        hostObjects(structuredClone(p.input)) as FileBoundaryInput,
      )
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
      if (p.expected.detail !== undefined) assert.equal(v.evidence.detail, p.expected.detail)
      assertUnsat(v, p.expected.obligation, p.id)
      // Deterministic and pure: a replay deep-equals.
      const again = evaluateFileBoundaryOracle(
        hostObjects(structuredClone(p.input)) as FileBoundaryInput,
      )
      assert.deepEqual(again, v, `${p.id}: replay`)
    })
  }

  it('flow-canary: unsequenced, duplicate and out-of-order facts carry the flow Before diff', () => {
    const fc = readCorpus('r305-c60-flow-canary-straddle-fp') as {
      flowCanaryPins: readonly {
        id: string
        input: Omit<FlowCanaryInput, 'mintLedger' | 'factLog'> & {
          mintLedger: readonly FlowCanaryMint[]
          factLog: readonly Omit<FlowCanaryFact, 'origin'>[]
        }
      }[]
    }
    const twin = fc.flowCanaryPins.find(
      p => p.id === 'c60-flow-canary-tp-grant-to-third-tenant-after-anon',
    )!.input
    const facts: FlowCanaryFact[] = twin.factLog.map(f => ({
      ...f,
      origin: 'http://127.0.0.1:4400',
    }))
    const run = (log: readonly FlowCanaryFact[], mint: FlowCanaryMint = twin.mintLedger[0]!) =>
      evaluateFlowCanary({
        ...twin,
        // c60-8832cfae23: the pin predates prober identity attestation: host-attested zero extra ids.
        probeIdentifiers: twin.probeIdentifiers ?? [],
        mintLedger: new Map([[mint.value, mint]]),
        factLog: log,
      })
    const at = (id: string, seq: number) =>
      facts.map(f => (f.exchangeId === id ? { ...f, seq } : f))
    const code = 'flow_fact_not_before'

    const ok = run(facts)
    assert.equal(ok.confirmed, true, ok.reason)
    assertUnsat(ok, null, 'confirming twin')

    const swap = run(
      facts.map(f =>
        f.exchangeId === 'probe'
          ? { ...f, seq: 1 }
          : f.exchangeId === 'seed'
            ? { ...f, seq: 3 }
            : f,
      ),
      { ...twin.mintLedger[0]!, seq: 0 },
    )
    assert.equal(swap.reasonCode, 'seq_order')
    assertUnsat(swap, notBefore(code, ['seed', 'probe'], 'after'), 'probe before seed')

    // The mint ledger arm completes after the seed: the diff cites the sealed ledger arm (never a host exchange id).
    const late = run(at('seed', 0))
    assert.equal(late.reasonCode, 'seq_order')
    assertUnsat(late, notBefore(code, ['\0flow-canary:mint', 'seed'], 'after'), 'mint after seed')

    // R3-05 review: mint < seed < probe hold but the anon control precedes the seed; the third leg is the cited one.
    const anonId = twin.anonControlExchangeId
    const reseq: Readonly<Record<string, number>> = { [anonId]: 2, seed: 3, probe: 4 }
    const anonFirst = run(facts.map(f => ({ ...f, seq: reseq[f.exchangeId] ?? f.seq })))
    assert.equal(anonFirst.confirmed, false)
    assert.equal(anonFirst.reasonCode, 'seq_order')
    assertUnsat(anonFirst, notBefore(code, ['seed', anonId], 'after'), 'anon before seed')

    const dup = run([...facts, { ...facts[0]!, exchangeId: 'dup' }])
    assert.equal(dup.reasonCode, 'duplicate_exchange')
    assertUnsat(dup, notBefore(code, ['seed', 'dup'], 'concurrent'), 'duplicate seq')

    const neg = run(at('seed', -1))
    assert.equal(neg.reasonCode, 'malformed_input')
    assertUnsat(neg, notBefore(code, ['\0flow-canary:origin', 'seed'], 'concurrent'), 'unsequenced')

    // A reject before any host order is read carries no diff.
    const unminted = evaluateFlowCanary({ ...twin, mintLedger: new Map(), factLog: facts })
    assert.equal(unminted.reasonCode, 'canary_unminted')
    assertUnsat(unminted, null, 'unminted')
  })

  it('field-scope-rls: an observation straddling the mint rejects on order and carries no diff (R1)', () => {
    const fs = readCorpus('r305-c60-field-scope-rls-straddle-fp') as {
      fieldScopePins: readonly {
        id: string
        input: {
          exchanges: RawFactExchangeInput[]
          mintedCanaries: MintedCanaryInput[]
          claim: FieldScopeRlsClaim
        }
      }[]
    }
    const base = fs.fieldScopePins.find(
      p => p.id === 'c60-field-scope-rls-share-stamped-before-window-tp',
    )!.input
    const run = (inp: typeof base) =>
      evaluateFieldScopeRls({
        graph: buildEvidenceFactGraph({
          exchanges: inp.exchanges,
          mintedCanaries: inp.mintedCanaries,
        }),
        claim: inp.claim,
      })
    const ok = run(structuredClone(base))
    assert.equal(ok.confirmed, true, ok.reason)
    assertUnsat(ok, null, 'confirming twin')

    for (const arm of ['privilegedExchangeId', 'witnessExchangeId'] as const) {
      const inp = structuredClone(base)
      const mint = inp.exchanges.find(e => e.exchangeId === 'mint')!
      const ex = inp.exchanges.find(e => e.exchangeId === inp.claim[arm])!
      ;(ex as { sentOrder?: number | null }).sentOrder = mint.doneOrder ?? null
      const v = run(inp)
      assert.equal(v.confirmed, false, arm)
      assert.equal(v.rejectedBy, 'order_before_mint', arm)
      // pmr-e02a2d2ee3de: no production reader consumes a field-scope diff, so the verdict never produces one.
      assertUnsat(v, null, arm)
    }

    // The ledger seq naming a different exchange rejects on the mint binding, never on an order leg.
    const unbound = structuredClone(base)
    const mint = unbound.exchanges.find(e => e.exchangeId === 'mint')!
    ;(unbound.mintedCanaries[0] as { mintSeq: number }).mintSeq = (mint.seq as number) + 1
    const v = run(unbound)
    assert.equal(v.rejectedBy, 'canary_mint_unbound')
    assertUnsat(v, null, 'mint unbound')
  })

  describe('header-contract open redirect', () => {
    const T = 'https://app.target.test'
    const C = 'https://kovo-redirect-6c2f80e14b9d3a57.invalid'
    const FORM = { 'content-type': 'text/plain', origin: 'null', 'sec-fetch-site': 'cross-site' }
    const VICTIM = {
      principal: 'victim',
      credentialFingerprint: 'fp-victim',
      requestHeaders: { authorization: 'Bearer victim-token-k3a1' },
    }
    const code = 'redirect_round_arm_not_before'
    const xch = (id: string, seq: number, path: string, o: Partial<WitnessedWireExchange> = {}) =>
      sealWitnessedWireExchange({
        hostWitness: createHostVerifiedExchangeWitness(`k3a-${id}`),
        seq,
        origin: T,
        method: 'GET',
        path,
        status: 302,
        principal: 'anonymous',
        credentialFingerprint: '',
        ...o,
      })
    const form = (next: string) => ({
      method: 'POST',
      requestHeaders: FORM,
      requestBody: `next=${encodeURIComponent(next)}`,
    })
    const reflected = (c: WitnessedWireExchange) => {
      const v = xch('v', 1, '/go', { ...form(`${C}/x`), responseHeaders: { location: `${C}/x` } })
      return evaluateHeaderContract({
        mode: 'open_redirect',
        canaryOrigin: C,
        variantProbe: v,
        benignControl: c,
        transcript: [v, c],
      })
    }
    const control = (seq: number, o: Partial<WitnessedWireExchange> = {}) =>
      xch('c', seq, '/go', { ...form('/home'), responseHeaders: { location: '/home' }, ...o })

    it('a control completing before / with the variant, or never sealed, carries the round Before diff', () => {
      const ok = reflected(control(2))
      assert.equal(ok.confirmed, true, ok.reason)
      assertUnsat(ok, null, 'confirming twin')
      for (const [seq, relation] of [
        [0, 'after'],
        [1, 'concurrent'],
      ] as const) {
        const v = reflected(control(seq))
        assert.equal(v.rejectedBy, 'redirect_control_before_variant')
        assertUnsat(v, notBefore(code, ['k3a-v', 'k3a-c'], relation), `control seq ${seq}`)
      }
      const unsealed = reflected(control(2, { status: null as never }))
      assert.equal(unsealed.rejectedBy, 'redirect_control_before_variant')
      assertUnsat(
        unsealed,
        { code, causeKind: 'arm_unsealed', exchangeIds: ['k3a-c'], nextMove: 'cite_sealed_arm' },
        'status-less control',
      )
    })

    it('a stored write outside control < write < variant carries the round Before diff', () => {
      const loc = `${C}/landing`
      const trigger = (id: string, seq: number, location: string) =>
        xch(id, seq, '/continue', { ...VICTIM, responseHeaders: { location } })
      const write = (seq: number) =>
        xch('w', seq, '/api/settings', {
          method: 'POST',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ returnUrl: loc }),
        })
      const run = (c: number, w: number, v: number) => {
        const [ctl, wr, vp] = [trigger('c', c, '/home'), write(w), trigger('v', v, loc)]
        return evaluateHeaderContract({
          mode: 'open_redirect',
          canaryOrigin: C,
          variantProbe: vp,
          benignControl: ctl,
          transcript: [ctl, wr, vp].sort((a, b) => a.seq - b.seq),
        })
      }
      const ok = run(1, 2, 3)
      assert.equal(ok.confirmed, true, ok.reason)
      assertUnsat(ok, null, 'confirming twin')
      for (const [[c, w, v], ids, relation] of [
        [[1, 3, 2], ['k3a-w', 'k3a-v'], 'after'],
        [[2, 1, 3], ['k3a-c', 'k3a-w'], 'after'],
        [[1, 1, 3], ['k3a-c', 'k3a-w'], 'concurrent'],
      ] as const) {
        const out = run(c, w, v)
        assert.equal(out.rejectedBy, 'redirect_stored_write_out_of_order')
        assertUnsat(out, notBefore(code, ids, relation), `stored ${c}/${w}/${v}`)
      }
      // R3-05 review: a store write concurrent with the variant (control < write holds) cites the second leg.
      const wv = run(1, 2, 2)
      assert.equal(wv.confirmed, false)
      assert.equal(wv.rejectedBy, 'redirect_stored_write_out_of_order')
      assertUnsat(
        wv,
        notBefore(code, ['k3a-w', 'k3a-v'], 'concurrent'),
        'stored write concurrent variant',
      )
    })
  })
})
