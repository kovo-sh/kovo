// @kernel
/**
 * PPIR Wave-0 Track B1b: every confirmation evaluator the kernel facade (`src/server/kernel/index.ts`) exports returns
 * a confirmation only as its minted `KernelConfirmedVerdict` witness, and a rejection stays the plain unbranded verdict.
 *
 * Compile time (`tsc` checks every `@ts-expect-error` below): `kernel.evaluateTerminalOracle` keeps the brand on its
 * declared return type, a narrowed `confirmed: true` facade verdict is assignable to the witness, and neither a
 * rejected branch nor the raw oracle module's own confirmed verdict ever is. Runtime: the real corpus confirming
 * twins (browser CSRF / SSO, egress exfil, query differential, protocol state, algebraic eval, a terminal v8 decision) come back as
 * fresh frozen witnesses that are verdict-identical to the raw oracle, and their rejecting / clean-twin pins (plus a
 * sentinel-egress clean twin) come back as the oracle's own unminted verdict.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'

import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessEgressExfil,
  assessSentinelEgress,
  createKernel,
  evaluateAppStatedLimits,
  evaluateBrowserCsrf,
  evaluateBrowserSso,
  evaluateFlowCanary,
  evaluateIdentityBindingOracle,
  evaluateProtocolStateOracle,
  evaluateSignedUrlUploadPolicy,
  evaluateUniversalImpact,
  settleAlgebraicEvalRound,
  settleQueryDifferentialRound,
  type AlgebraicEvalConfirmedVerdict,
  type BoundKernel,
  type KernelConfirmedVerdict,
  type KernelWitnessedVerdict,
} from '../src/server/kernel/index.ts'
import {
  evaluateBrowserCsrf as rawEvaluateBrowserCsrf,
  type BrowserCsrfInput,
  type BrowserCsrfVerdict,
} from '../src/server/kernel/oracles/browser-csrf.ts'
import {
  evaluateBrowserSso as rawEvaluateBrowserSso,
  type BrowserSsoInput,
} from '../src/server/kernel/oracles/browser-sso.ts'
import {
  assessEgressExfil as rawAssessEgressExfil,
  assessSentinelEgress as rawAssessSentinelEgress,
  type EgressExfilInput,
  type SentinelEgressInput,
  type SentinelEgressVerdict,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import type { ProtocolStateVerdict } from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { evaluateProtocolStateOracle as rawEvaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  settleQueryDifferentialRound as rawSettleQueryDifferentialRound,
  type QueryDiffVerdict,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { TerminalOracleResult } from '../src/server/terminal-oracle-registry.ts'
import {
  settleAlgebraicEvalRound as rawSettleAlgebraicEvalRound,
  type AlgebraicEvalRound,
} from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { buildAlgebraicRound } from './helpers/algebraic-eval-round-kit.ts'
import {
  decidingRound,
  qdiffPinInput,
  sixArmRound,
  type QdiffPin,
} from './helpers/query-diff-canaries.ts'

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false

/** A Track B2-style host seam: settlement accepts only a kernel-minted witness, never a raw boolean. */
function settle<V extends { readonly confirmed: boolean }>(
  witness: KernelConfirmedVerdict<V>,
): true {
  return witness.confirmed
}

/* --- Compile-time witness checks (never executed; `tsc` is the assertion) --- */
export function witnessTypeChecks(
  kernel: BoundKernel,
  log: HostFactLog,
  csrf: BrowserCsrfInput,
  sentinel: SentinelEgressInput,
  round: AlgebraicEvalRound,
): void {
  const terminal = kernel.evaluateTerminalOracle(log, { kind: 'single_hop', receipt: {} })
  const terminalKeepsBrand: Equal<
    typeof terminal,
    KernelWitnessedVerdict<TerminalOracleResult>
  > = true
  if (terminal.confirmed) settle<TerminalOracleResult>(terminal)
  // @ts-expect-error A rejected terminal verdict is never a kernel-minted witness.
  else settle<TerminalOracleResult>(terminal)

  const cross = evaluateBrowserCsrf(csrf)
  const crossIsWitnessed: Equal<typeof cross, KernelWitnessedVerdict<BrowserCsrfVerdict>> = true
  if (cross.confirmed) settle<BrowserCsrfVerdict>(cross)
  // @ts-expect-error A rejected browser verdict is never a kernel-minted witness.
  else settle<BrowserCsrfVerdict>(cross)

  const egress = assessSentinelEgress(sentinel)
  if (egress.confirmed) settle<SentinelEgressVerdict>(egress)
  // @ts-expect-error A sentinel-egress refusal is never a kernel-minted witness.
  else settle<SentinelEgressVerdict>(egress)

  const algebraic = settleAlgebraicEvalRound(round)
  if (algebraic.ok)
    settle<{ readonly confirmed: true; readonly reason: 'confirmed' }>(algebraic.verdict)
  // @ts-expect-error An `algebraic_eval` miss carries no kernel-minted witness.
  else settle(algebraic.verdict)

  const raw = rawAssessSentinelEgress(sentinel)
  // @ts-expect-error The raw oracle module's own confirmed verdict was never minted by the facade.
  if (raw.confirmed) settle<SentinelEgressVerdict>(raw)

  const qd = settleQueryDifferentialRound(sixArmRound({} as never))
  const qdIsWitnessed: Equal<typeof qd, KernelWitnessedVerdict<QueryDiffVerdict>> = true
  const ps = evaluateProtocolStateOracle({} as never)
  const psIsWitnessed: Equal<typeof ps, KernelWitnessedVerdict<ProtocolStateVerdict>> = true
  if (ps.confirmed) settle<ProtocolStateVerdict>(ps)
  // A witness stays structurally a verdict, so existing `{ confirmed: true }` host callers keep compiling.
  const legacy: { readonly confirmed: true } | { readonly confirmed: false } = ps
  void [terminalKeepsBrand, crossIsWitnessed, qdIsWitnessed, psIsWitnessed, legacy]
}

/* --- Runtime: real corpus pins through the facade --- */
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const corpus: readonly Record<string, unknown>[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as Record<string, unknown>)
const pinsOf = <P>(key: string): P[] => corpus.flatMap(c => (c[key] as P[] | undefined) ?? [])

/** A facade confirmation is a fresh frozen witness, verdict-identical to the raw oracle's own confirmation. */
function assertMinted(witnessed: { readonly confirmed: boolean }, raw: unknown, id: string): void {
  assert.equal(witnessed.confirmed, true, id)
  assert.ok(
    Object.isFrozen(witnessed),
    `${id}: a confirmation leaves the kernel only as its frozen witness`,
  )
  assert.deepEqual(
    { ...witnessed },
    raw,
    `${id}: the witness relays the oracle's verdict unchanged`,
  )
}

/** A facade rejection is the oracle's own verdict, never minted (no witness envelope, `confirmed: false`). */
function assertUnminted(
  witnessed: { readonly confirmed: boolean },
  raw: unknown,
  id: string,
): void {
  assert.equal(witnessed.confirmed, false, id)
  assert.equal(
    Object.isFrozen(witnessed),
    Object.isFrozen(raw),
    `${id}: no witness envelope on a rejection`,
  )
  assert.deepEqual(witnessed, raw, id)
}

interface SidedPin<I> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: I
}

test('browser/cross-site facades mint every confirming twin and never a rejecting pin', () => {
  const csrf = pinsOf<SidedPin<BrowserCsrfInput>>('browserCsrfPins')
  const sso = pinsOf<SidedPin<BrowserSsoInput>>('browserSsoPins')
  for (const [pins, facade, raw] of [
    [csrf, evaluateBrowserCsrf, rawEvaluateBrowserCsrf],
    [sso, evaluateBrowserSso, rawEvaluateBrowserSso],
  ] as const) {
    assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
    for (const p of pins) {
      const want = (raw as (i: unknown) => unknown)(p.input)
      const got = (facade as (i: unknown) => { readonly confirmed: boolean })(p.input)
      if (p.side === 'tp') assertMinted(got, want, p.id)
      else assertUnminted(got, want, p.id)
    }
  }
})

test('egress facades: the confirming exfil twin is minted, rejects and a sentinel clean twin are not', () => {
  const pins = pinsOf<{ readonly id: string; readonly input: EgressExfilInput }>('egressExfilPins')
  let minted = 0
  for (const p of pins) {
    const want = rawAssessEgressExfil(p.input)
    const got = assessEgressExfil(p.input)
    if (want.confirmed) {
      minted++
      assertMinted(got, want, p.id)
    } else assertUnminted(got, want, p.id)
  }
  assert.ok(
    minted > 0 && minted < pins.length,
    'egress corpus carries confirming and rejecting pins',
  )
  // The confirming exfil twin as a sentinel round: the host sentinel never reached any callback (clean twin).
  const twin = pins.find(p => rawAssessEgressExfil(p.input).confirmed)!.input
  const sentinel: SentinelEgressInput = {
    ...twin,
    actorId: twin.attackerActorId,
    sentinel: { plaintext: 'kovo_fs_sentinel_0f1e2d3c4b5a69788796a5b4c3d2e1f0', plantedAtMs: 0 },
  }
  assertUnminted(
    assessSentinelEgress(sentinel),
    rawAssessSentinelEgress(sentinel),
    'sentinel clean twin',
  )
})

test('relayed custody facades: query-differential and protocol-state twins mint only on confirmation', () => {
  const qd = pinsOf<QdiffPin>('qdiffPins')
  assert.ok(qd.some(p => p.side === 'tp'))
  for (const p of qd) {
    const round = decidingRound(sixArmRound(qdiffPinInput(p)))
    const want = rawSettleQueryDifferentialRound(round)
    const got = settleQueryDifferentialRound(round)
    if (p.side === 'tp') assertMinted(got, want, p.id)
    else assertUnminted(got, want, p.id)
  }
  // The protocol-state sub-oracles `evaluateProtocolStateOracle` dispatches (jwt_oauth_bypass settles causally).
  const subOracles = new Set(['csrf_bypass', 'serial_twin_race', 'authority_twin_mass_assign'])
  const ps = pinsOf<SidedPin<unknown> & { readonly oracle: string }>('c13Pins').filter(p =>
    subOracles.has(p.oracle),
  )
  assert.ok(ps.some(p => p.side === 'tp') && ps.some(p => p.side === 'fp'))
  for (const p of ps) {
    const want = rawEvaluateProtocolStateOracle(p as never)
    const got = evaluateProtocolStateOracle(p as never)
    if (p.side === 'tp') assertMinted(got, want, p.id)
    else assertUnminted(got, want, p.id)
  }
})

const REFUND_KEY = 'ppir-terminal-mint-signing-key-0001'

/** A 60.00 order refunded once per `refundIds` entry, as the signed host transcript of the v8 conservation oracle. */
function refundRound(refundIds: readonly string[]): HostFactLog {
  const sign = (id: string, seq: number, json: object, amount?: number): HostTranscriptEntry => {
    const route = amount === undefined ? '/v1/orders/1001' : '/v1/orders/1001/refund'
    const unsigned: Omit<HostTranscriptEntry, 'hostSignature'> = {
      exchangeId: id,
      seq,
      timestampMs: 1_700_000_000_000 + 100 * seq,
      actorPersona: 'member_a',
      step: {
        id,
        arm: amount === undefined ? 'control' : 'probe',
        method: amount === undefined ? 'GET' : 'POST',
        route,
        pathAndQuery: route,
        status: 200,
        json,
        body: JSON.stringify(json),
        actor: {
          ...{ handle: 'member_a', role: 'member', tenant: 'tenant-a' },
          ...{ auth: 'bearer', sameSite: null },
        },
        requestHeaders: { authorization: 'Bearer member-a' },
        ...(amount === undefined ? {} : { requestJson: { amount } }),
      },
    }
    return { ...unsigned, hostSignature: signHostRecord(unsigned, REFUND_KEY) }
  }
  const order = (refunded: number) => ({ id: '1001', paid_cents: 6000, refunded_cents: refunded })
  return HostFactLog.fromTranscript({
    entries: [
      sign('r_base', 1, order(0)),
      ...refundIds.map((id, i) => sign(id, i + 2, { refund_id: id, amount_cents: 6000 }, 6000)),
      sign('r_fin', refundIds.length + 2, order(6000 * refundIds.length)),
    ],
  })
}

test('kernel.evaluateTerminalOracle mints a recorded over-refund and never its single-refund clean twin', () => {
  const kernel = createKernel()
  for (const actions of [['r_a1', 'r_a2'], ['r_a1']]) {
    const log = refundRound(actions)
    const pointer = {
      kind: 'v8_family',
      family: 'economic_conservation',
      rawInput: {
        ...{ equation: 'over_refund', baselineReadback: 'r_base' },
        ...{ actions, finalReadback: 'r_fin' },
      },
    } as const
    const policy = { signingKey: REFUND_KEY }
    const got = kernel.evaluateTerminalOracle(log, pointer, policy)
    const want = kernel.terminalOracles.evaluate(log, pointer, policy)
    if (actions.length === 2) assertMinted(got, want, 'terminal over-refund')
    else assertUnminted(got, want, 'terminal single refund')
  }
})

test('every non-authz facade binding is its witnessed free export (one path)', () => {
  const kernel = createKernel()
  assert.equal(kernel.evaluateSignedUrlUploadPolicy, evaluateSignedUrlUploadPolicy)
  assert.equal('evaluateXffRateLimitBypass' in kernel, false)
  assert.equal(kernel.evaluateAppStatedLimits, evaluateAppStatedLimits)
  assert.equal(kernel.evaluateFlowCanary, evaluateFlowCanary)
  assert.equal(kernel.evaluateIdentityBindingOracle, evaluateIdentityBindingOracle)
  assert.equal(kernel.evaluateUniversalImpact, evaluateUniversalImpact)
})

test('settleAlgebraicEvalRound mints its discharge and never its missing-twin miss', () => {
  const confirming = buildAlgebraicRound().round as AlgebraicEvalRound
  const raw = rawSettleAlgebraicEvalRound(confirming)
  const got = settleAlgebraicEvalRound(confirming)
  assert.equal(raw.ok, true, 'the kit round discharges on the raw adapter')
  assert.ok(got.ok, 'the facade discharges the same round')
  assert.ok(Object.isFrozen(got), 'a discharge leaves the kernel frozen')
  assert.equal(
    got.entropyBits,
    raw.ok ? raw.entropyBits : Number.NaN,
    'entropyBits relayed verbatim',
  )
  const { verdict, ...adapterFields } = got
  assert.deepEqual(adapterFields, raw, 'every adapter field is preserved')
  const witness: AlgebraicEvalConfirmedVerdict = verdict
  assert.ok(Object.isFrozen(witness), 'the confirmation is its frozen minted witness')
  assert.deepEqual({ ...witness }, { confirmed: true, reason: 'confirmed' })

  const draft = buildAlgebraicRound()
  draft.round.challenges[0]!.malformedTwin = { kind: 'missing' }
  const missRound = draft.round as AlgebraicEvalRound
  const rawMiss = rawSettleAlgebraicEvalRound(missRound)
  const miss = settleAlgebraicEvalRound(missRound)
  assert.equal(miss.ok, false, 'a round missing its malformed-eval twin never discharges')
  assert.equal('verdict' in miss, false, 'a miss carries no witness')
  assert.equal(Object.isFrozen(miss), Object.isFrozen(rawMiss), 'no witness envelope on a miss')
  assert.deepEqual(miss, rawMiss, 'the adapter miss passes through unchanged')
})
