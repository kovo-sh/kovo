/**
 * PGT-E3: the host producer of the id-addressed `oob_custody` causal request (`layer: verify`). The host assembles an
 * `OobCustodyCausalRequest` from its own custody only, and `kernel.evaluateCausalProof` settles it:
 *  - the round's complete recorded fact ledger (every arm cited by host exchange id);
 *  - the probe / control carriers' host spans (`liveExchangeWallClock` stamps on the fact log);
 *  - each carrier's `HostCanary`, whose entropy comes from the broker's own token grammar (never a claimed value);
 *  - every broker receipt on either token up to the host watch close, with the broker's peer attestation mapped to
 *    `external` only for a preamble HMAC-bound to THIS run (any other verdict is `host_self`, which vetoes);
 *  - the window (`direct_trigger`, or a `stored_trigger` with the probe's and the control's own trigger hops).
 * The K4 `custodyBoundary` tier rides beside the request unchanged and is the leaf's `boundary` custody. Every
 * producer miss is a named `unarmed` reason; only the kernel settles a verdict.
 */
import { tokenPattern } from '../../boundary/transport/canary-broker-callback.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type {
  HostCanary,
  HostExchangeSpan,
  OobListenerHit,
  OobListenerProtocol,
  OobTriggerShape,
} from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { CausalProofFacadeResult, OobCustodyCausalRequest } from '../../kernel/index.ts'
import type {
  OobBoundaryTier,
  OobCustodyInput,
  OobReceiptCustodyBoundary,
} from '../../kernel/oracles/oob-custody.ts'
import {
  attestOobAddressClass,
  type OobAddressClassAttestation,
} from '../../kernel/support/oob-custody-trigger.ts'
import type { ProveOobCallback, ProveOobCustodyPort, ProveOobMint } from './prove-host-ports.ts'
import { carriedMints, type OobTriggerLineage } from './support/oob-trigger-lineage.ts'
import { factEndMs, factStartMs } from './support/oob-custody-assembly.ts'
import { evaluateCausalProofWithKis, type CausalKisCore } from './prove-causal-authz-settlement.ts'

const HEX_DIGIT_BITS = 4

/**
 * The broker canary a token is: a whole `tokenPattern` match is a host mint whose entropy is its random hex digest
 * (the run of hex digits after the grammar's last `-`); anything else was never minted by the broker.
 */
export function brokerCanaryOf(token: string): HostCanary {
  if (tokenPattern.exec(token)?.[0] !== token) return { kind: 'model_supplied' }
  const digest = token.slice(token.lastIndexOf('-') + 1)
  return { kind: 'host_minted', value: token, entropyBits: digest.length * HEX_DIGIT_BITS }
}

/** One carrier arm: the host canary it carries and the recorded exchange that carried it. */
export interface OobCausalCarrier {
  readonly canary: HostCanary
  /** The broker token receipts are keyed by (equal to a host-minted canary's value). */
  readonly token: string
  readonly exchangeId: string
}

/** The round's window: first order, or a stored write each arm's own trigger hop later fired. */
export type OobCausalWindow =
  | { readonly kind: 'direct_trigger' }
  | {
      readonly kind: 'stored_trigger'
      readonly probeTrigger: string
      readonly controlTrigger: string
    }

/** Everything the host recorded for one OOB round (every field host-recorded or broker-attested). */
export interface OobCausalHostRound {
  readonly runId: string
  /** Every recorded exchange of the round, in round order. */
  readonly facts: readonly Readonly<HostExchangeFact>[]
  readonly probe: OobCausalCarrier
  readonly control:
    | { readonly kind: 'sent'; readonly carrier: OobCausalCarrier }
    | { readonly kind: 'missing' }
  readonly window: OobCausalWindow
  /** Broker receipts read for both tokens at `watchUntilMs` (later receipts are outside the watch). */
  readonly callbacks: readonly ProveOobCallback[]
  readonly watchUntilMs: number
  readonly addressClass: OobAddressClassAttestation
  /** The K4 boundary tier of the same round (null: K4 did not confirm one), preserved beside the request. */
  readonly custodyBoundary: OobReceiptCustodyBoundary | null
}

export type OobCausalUnarmedReason =
  | 'probe_unrecorded'
  | 'control_unrecorded'
  | 'trigger_unrecorded'
  | 'arm_untimed'
  | 'watch_untimed'

/** The arming of one round: a named producer miss, or the kernel request with its K4 boundary beside it. */
export type OobCustodyCausalArming =
  | { readonly kind: 'unarmed'; readonly reason: OobCausalUnarmedReason }
  | {
      readonly kind: 'armed'
      readonly request: OobCustodyCausalRequest
      readonly custodyBoundary: OobReceiptCustodyBoundary | null
    }

const unarmed = (reason: OobCausalUnarmedReason): OobCustodyCausalArming => ({
  kind: 'unarmed',
  reason,
})

/**
 * A recorded fact as the kernel's raw ledger row (round order is the ledger `seq`). Its sealed host stamps are the
 * fact's host-ms window, the same clock as every leaf span and listener receipt: the kernel binds each leaf span to
 * them (QA-F25EF5CEB n5), so an unwindowed fact stays unstamped and binds no span.
 */
const ledgerRowOf = (f: Readonly<HostExchangeFact>, i: number): RawFactExchangeInput => ({
  exchangeId: f.exchangeId,
  seq: i + 1,
  sentOrder: factStartMs(f),
  doneOrder: factEndMs(f),
  origin: f.origin,
  method: f.method,
  pathAndQuery: f.pathAndQuery,
  actorPersona: f.actor,
  tenant: f.actorTenant,
  role: f.actorRole,
  status: f.status,
  requestHeaders: { ...f.requestHeaders },
  requestBody: f.rawRequestBody,
  responseHeaders: { ...f.responseHeaders },
  responseBody: f.rawResponseBody,
})

/** Broker wire protocol as a listener protocol; an unknown one is non-connecting (it can only veto). */
function listenerProtocolOf(protocol: string): OobListenerProtocol {
  switch (protocol.toLowerCase()) {
    case 'http':
      return 'http'
    case 'https':
      return 'https'
    case 'tcp':
      return 'tcp'
    default:
      return 'dns'
  }
}

/** Only a lab egress preamble HMAC-bound to this run attributes an external peer; every other verdict vetoes. */
const listenerHitOf = (c: ProveOobCallback, runId: string): OobListenerHit => ({
  token: c.token,
  protocol: listenerProtocolOf(c.protocol),
  peer:
    c.peerAttestation?.kind === 'attested' && c.peerAttestation.runId === runId
      ? 'external'
      : 'host_self',
  receivedAtMs: c.receivedAtMs,
})

/** Builds the round's `oob_custody` causal request from host custody alone (pure). */
export function buildOobCustodyCausalRequest(round: OobCausalHostRound): OobCustodyCausalArming {
  const byId = new Map(round.facts.map(f => [f.exchangeId, f]))
  const spanOf = (id: string): HostExchangeSpan | null => {
    const f = byId.get(id)
    if (f === undefined) return null
    const startedAtMs = factStartMs(f)
    const endedAtMs = factEndMs(f)
    return Number.isSafeInteger(startedAtMs) && Number.isSafeInteger(endedAtMs)
      ? { exchangeId: id, startedAtMs, endedAtMs }
      : null
  }
  if (!byId.has(round.probe.exchangeId)) return unarmed('probe_unrecorded')
  const w = round.window
  if (w.kind === 'stored_trigger' && !(byId.has(w.probeTrigger) && byId.has(w.controlTrigger)))
    return unarmed('trigger_unrecorded')
  const shapeOf = (carrierId: string, triggerId: string | null): OobTriggerShape | null => {
    const carrier = spanOf(carrierId)
    if (carrier === null) return null
    if (triggerId === null) return { kind: 'direct_trigger', trigger: carrier }
    const trigger = spanOf(triggerId)
    return trigger === null ? null : { kind: 'stored_trigger', write: carrier, trigger }
  }
  const probeArms = shapeOf(
    round.probe.exchangeId,
    w.kind === 'stored_trigger' ? w.probeTrigger : null,
  )
  if (probeArms === null) return unarmed('arm_untimed')
  let control: OobCustodyCausalRequest['callback']['control'] = { kind: 'missing' }
  let controlTwin: OobCustodyCausalRequest['controlTwin'] = { kind: 'missing' }
  if (round.control.kind === 'sent') {
    const c = round.control.carrier
    if (!byId.has(c.exchangeId)) return unarmed('control_unrecorded')
    const arms = shapeOf(c.exchangeId, w.kind === 'stored_trigger' ? w.controlTrigger : null)
    if (arms === null) return unarmed('arm_untimed')
    control = { kind: 'observed', canary: c.canary, arms }
    // The sealed benign twin cites the same control exchanges the leaf's control spans name (kernel controlTwinGate).
    controlTwin =
      w.kind === 'stored_trigger'
        ? { kind: 'stored_trigger', write: c.exchangeId, trigger: w.controlTrigger }
        : { kind: 'direct_trigger', trigger: c.exchangeId }
  }
  if (!Number.isSafeInteger(round.watchUntilMs)) return unarmed('watch_untimed')
  const tokens = new Set([
    round.probe.token,
    ...(round.control.kind === 'sent' ? [round.control.carrier.token] : []),
  ])
  const hits = round.callbacks
    .filter(c => tokens.has(c.token) && c.receivedAtMs <= round.watchUntilMs)
    .map(c => listenerHitOf(c, round.runId))
  const request: OobCustodyCausalRequest = {
    family: 'oob_custody',
    ledger: round.facts.map(ledgerRowOf),
    premises: [],
    probe: round.probe.exchangeId,
    window: w.kind === 'stored_trigger' ? { kind: 'stored_trigger', trigger: w.probeTrigger } : w,
    controlTwin,
    callback: {
      canary: round.probe.canary,
      arms: probeArms,
      control,
      addressClass: round.addressClass,
      listener: { hits, watchUntilMs: round.watchUntilMs },
      // P2-2A6: the K4 tier is the leaf's host boundary custody (a direct trigger without one is a blind webhook).
      boundary:
        round.custodyBoundary === null
          ? { kind: 'external_blind' }
          : { kind: 'tier_attested', ...round.custodyBoundary },
    },
  }
  return { kind: 'armed', request, custodyBoundary: round.custodyBoundary }
}

/** A settled round: the kernel's facade result plus the K4 boundary tier that rode beside the request. */
export interface OobCustodyCausalSettlement {
  readonly result: CausalProofFacadeResult
  readonly custodyBoundary: OobReceiptCustodyBoundary | null
}

/**
 * Settles an armed round through `kernel.evaluateCausalProof` (the only verdict source), via the run's KIS tap
 * (`evaluateCausalProofWithKis`): every evaluation, confirmed AND rejected, persists a replayable causal capsule.
 */
export function settleOobCustodyCausal(
  core: CausalKisCore,
  arming: Extract<OobCustodyCausalArming, { readonly kind: 'armed' }>,
): OobCustodyCausalSettlement {
  return {
    result: evaluateCausalProofWithKis(core, arming.request),
    custodyBoundary: arming.custodyBoundary,
  }
}

/**
 * PGT-E3: settles the round through `kernel.evaluateCausalProof` (this module) beside the K4
 * verdict. Counters only: broker canaries carry 96 random bits, below the causal oracle's 128-bit canary floor, so a
 * causal veto here would reject every OOB round until the broker mints wider tokens.
 */
export async function countRoundOobCausal(
  round: {
    readonly port: Extract<ProveOobCustodyPort, { readonly kind: 'bound' }>
    readonly runId: string
    readonly mints: readonly ProveOobMint[]
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly settled: { readonly input: OobCustodyInput; readonly lineage: OobTriggerLineage }
  },
  opts: {
    readonly tier: OobBoundaryTier | null
    readonly reread: { readonly deadlineMs: number; readonly signal: AbortSignal }
    readonly onCounter: ((name: string, delta?: number) => void) | undefined
    readonly causalCore: CausalKisCore
  },
): Promise<void> {
  const { port, facts, settled } = round
  const carrierOf = (exchangeId: string | undefined, inert: boolean) => {
    const fact = facts.find(f => f.exchangeId === exchangeId)
    const own = round.mints.filter(m => (m.carrier === 'inert') === inert)
    const [m, ...more] = fact ? carriedMints(own, fact) : []
    return fact && m && more.length === 0
      ? { canary: brokerCanaryOf(m.token), token: m.token, exchangeId: fact.exchangeId }
      : null
  }
  const probe = carrierOf(settled.input.probe.exchangeId, false)
  if (probe === null)
    return opts.onCounter?.('coding_prove.oob.causal.unarmed.probe_carrier_unbound')
  const control = carrierOf(settled.input.inertControl?.exchangeId, true)
  const l = settled.lineage
  const watchUntilMs = Date.now()
  const tokens = [probe.token, ...(control ? [control.token] : [])]
  const arming = buildOobCustodyCausalRequest({
    ...{ runId: round.runId, facts, probe, watchUntilMs },
    control: control ? { kind: 'sent', carrier: control } : { kind: 'missing' },
    window:
      l.kind === 'stored_trigger_bound'
        ? {
            kind: 'stored_trigger',
            probeTrigger: l.probeTrigger.exchangeId,
            controlTrigger: l.controlTrigger.exchangeId,
          }
        : { kind: 'direct_trigger' },
    callbacks: await port.drainOobEvents(tokens, opts.reread),
    addressClass: attestOobAddressClass(port.collector(() => facts).addressClass()),
    custodyBoundary: opts.tier ? { tier: opts.tier, probeExchangeId: probe.exchangeId } : null,
  })
  if (arming.kind === 'unarmed')
    return opts.onCounter?.(`coding_prove.oob.causal.unarmed.${arming.reason}`)
  const { result, custodyBoundary } = settleOobCustodyCausal(opts.causalCore, arming)
  const boundary = custodyBoundary?.tier ?? 'no_k4_boundary'
  opts.onCounter?.(
    result.ok
      ? `coding_prove.oob.causal.confirmed.${boundary}`
      : `coding_prove.oob.causal.rejected.${result.rejectCode}.${boundary}`,
  )
}
