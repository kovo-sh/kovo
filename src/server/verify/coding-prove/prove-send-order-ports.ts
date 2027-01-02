/**
 * What the prove host reads for a delivery attribution (`delivery-attribution.ts`, `layer: verify`): the round's host order,
 * and at its close the run's whole record beside the lab's captured mails and webhooks. No sends, no verdicts.
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { SealedDeliveryFact } from '../../core/ports/sealed-effect-witness.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { SeedRecipeDriftError } from '../../runtime/lab/ext-mock-http.ts'
import { mailTextOf } from '../../runtime/lab/ext-mock-smtp.ts'
import {
  attributeSealedDeliveries,
  type DeliveryRecord,
  type DeliveryRunRow,
  type SendOrderPorts,
} from '../policy-corroboration/delivery-attribution.ts'
import { mintsOf, requestTextOf } from '../policy-corroboration/wire-facts.ts'
import { captureHostGapSnapshot, type RejectedRoundGap } from '../replay/kis-host-gap-capsule.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostNsSpan, roundHostOrder } from './prove-host-order.ts'
import { factHostPersonaOf } from './prove-host-persona-attribution.ts'
import { activeDialOf, dialedCloneOf } from './prove-fork-round-ledger.ts'
import {
  clonePlaneCapturesOf,
  evidenceFactLog,
  type ProvePlaneCapturePort,
} from './prove-host-ports.ts'
import { projectKernelExchange, universeStampOf } from './prove-prior-run-grants.ts'
import { isNonMutatingHop } from './graphql-read-wire-attestation.ts'
import type { RoundState } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

export const sendOrderPortsOf = (
  core: Pick<ProveHostCore, 'evidence'>,
  state: RoundState,
): SendOrderPorts => ({
  orderStampOf: id => evidenceFactLog(core.evidence)?.getExchangeOrderStamp(id),
  roundOrderOf: id => roundHostOrder(state, id),
  roundNsOf: id => roundHostNsSpan(state, id),
})

/** The VM clone the round's wire is on, or was on last (`null`: the live target, or a fork the host engine booted). */
function roundCloneOf({ fork }: Pick<RoundState, 'fork'>): string | null {
  if (activeDialOf(fork).kind === 'fork') return dialedCloneOf(fork)
  switch (fork.universe.kind) {
    case 'fork_scope':
    case 'fork_spent': {
      const last = fork.served.at(-1)
      return last?.kind === 'template_clone' ? last.cloneId : null
    }
    default:
      return null
  }
}

/** The planes that hold what the round's target sent, and whether they are one VM clone's own. */
export interface RoundPlaneCaptures {
  readonly of: 'run' | 'clone'
  readonly captures: ProvePlaneCapturePort
}

/**
 * Where the mails and webhooks of the round's target land: a VM clone's in planes of its own, every other universe's (a
 * container fork shares the run's ext host) in the run's. A clone no plane observes reads `unavailable`, never the run's.
 */
export function roundPlaneCapturesOf(
  { planeCaptures: run }: Pick<ProveHostCore, 'planeCaptures'>,
  state: Pick<RoundState, 'fork'>,
): RoundPlaneCaptures {
  const clone = roundCloneOf(state)
  if (clone === null || run.kind === 'unavailable') return { of: 'run', captures: run }
  return { of: 'clone', captures: clonePlaneCapturesOf(run, clone) }
}

/** Count a read of the round's mails and webhooks that failed because no plane observes the VM clone it ran on. */
export function countUnreadClonePlane(
  core: Pick<ProveHostCore, 'planeCaptures' | 'onCounter'>,
  state: Pick<RoundState, 'fork'>,
): void {
  const { of, captures } = roundPlaneCapturesOf(core, state)
  if (of === 'clone' && captures.kind === 'unavailable')
    core.onCounter?.('coding_prove.host_gap.clone_plane_unread')
}

type BoundCaptures = Extract<ProvePlaneCapturePort, { readonly kind: 'bound' }>['port']

/**
 * A captured delivery's bytes, and its text with every transfer encoding of a mail undone. `null`: later captures pushed
 * it out of the ring, whose journal record outlives it. Any other failed read is a host defect and still throws.
 */
function contentOf(
  port: BoundCaptures,
  record: DeliveryRecord,
): { bytes: Buffer; text: string } | null {
  try {
    if (record.kind === 'smtp_delivery') {
      const { raw } = port.smtp.get(record.mailSeq)
      return { bytes: Buffer.from(raw, 'latin1'), text: mailTextOf(raw) }
    }
    const bytes = Buffer.from(port.http.exchange(record.exchangeSeq).bodyBase64, 'base64')
    return { bytes, text: bytes.toString('utf8') }
  } catch (err) {
    if (err instanceof SeedRecipeDriftError) return null
    throw err
  }
}

const universeIdOf = (log: HostFactLog, fact: Readonly<HostExchangeFact>): string | null => {
  const { stateUniverse } = universeStampOf(log, fact)
  return stateUniverse.kind === 'fork'
    ? stateUniverse.forkId
    : stateUniverse.kind === 'canonical'
      ? stateUniverse.kind
      : null
}

function runRowOf(log: HostFactLog, fact: Readonly<HostExchangeFact>): DeliveryRunRow {
  const persona = factHostPersonaOf(fact)?.persona ?? fact.actor
  const { recorded } = projectKernelExchange(fact)
  const body = fact.rawResponseBody
  // Bytes that are no text (an archive, an image) may hold what the recorded text does not show.
  const isWhole =
    body !== null &&
    !body.includes('\uFFFD') &&
    !body.includes('\0') &&
    !carriesBodyTruncatedMark(fact.responseHeaders)
  const shown = [
    ...Object.values(fact.responseHeaders),
    body,
    JSON.stringify(recorded.responseJson),
  ]
  return {
    exchangeId: fact.exchangeId,
    forkId: universeIdOf(log, fact),
    actorPersona: isUnauthenticatedPersonaId(persona) ? null : persona,
    requestText: requestTextOf({
      ...{ exchangeId: fact.exchangeId, seq: fact.seq, origin: fact.origin, method: fact.method },
      ...{ path: fact.pathAndQuery, requestBody: fact.rawRequestBody },
      status: fact.status ?? 0, // Never read for the request's text.
      requestHeaders: { ...fact.requestHeaders },
      ...{ actorPersona: persona, actorTenant: fact.actorTenant },
    }),
    answer: isWhole ? { kind: 'whole', text: shown.join('\n') } : { kind: 'not_kept' },
    mayHaveWritten: !isNonMutatingHop(fact),
  }
}

/** The mails and webhooks the probe of a closing round alone caused (`[]`: none, or the host cannot tell). */
export function sealedDeliveriesOf(
  core: ProveHostCore,
  state: RoundState,
  gap: Omit<RejectedRoundGap, 'deliveries' | 'rejection'>,
): readonly SealedDeliveryFact[] {
  const log = evidenceFactLog(core.evidence)
  const { captures } = roundPlaneCapturesOf(core, state)
  countUnreadClonePlane(core, state)
  if (log === undefined || captures.kind === 'unavailable') return []
  const deliveries = (['smtp_delivery', 'webhook_delivery'] as const).flatMap(kind => {
    const { status, records } = captures.port.sensors.envelopeFor(kind)
    return status === 'complete' ? records : []
  })
  const minted = state.canaries.filter(c => c.kind === 'mutationCanary')
  const snapshot = captureHostGapSnapshot(gap, gap.custody)
  const probe = snapshot.facts.find(f => f.exchangeId === gap.claims.probe)
  if (deliveries.length === 0 || minted.length === 0 || probe === undefined) return []
  return attributeSealedDeliveries({
    probeExchangeId: probe.exchangeId,
    rows: () => log.orderedExchanges().map(f => runRowOf(log, f)),
    deliveries,
    addresses: minted.flatMap(c => (c.format === undefined ? [] : [c.plaintext])),
    causeMints: minted.map(c => c.plaintext),
    counterpartyMints: [...mintsOf(snapshot, probe)].flatMap(([mint, custody]) =>
      custody === 'counterparty' ? [mint] : [],
    ),
    contentOf: record => {
      const content = contentOf(captures.port, record)
      if (content === null) core.onCounter?.(`coding_prove.host_gap.${record.kind}_evicted`)
      return content
    },
    round: state.exchanges,
    order: sendOrderPortsOf(core, state),
  })
}
