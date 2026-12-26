/**
 * L9-05 K1 (§4.1): the host derivation of session custody for the arms of a settled chain, over the FULL run fact log.
 * A stamp only ever removes credit: an accepted write is `poisoned`; a consumer or its decoy is `clean` only when its
 * window, arm identity and jar lineage are attested and no possibly landed write can have touched its session.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import type {
  SessionCustody,
  SessionCustodyGap,
  SessionPoisonCause,
} from '../../core/ports/session-custody-port.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import {
  clockArmOf,
  clockSpanOf,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../../kernel/support/host-order.ts'
import { stepMayMutate } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'

/** The exchange ids of one chain edge: the producer, the consumer and the consumer's decoy-first ablation. */
export interface ChainCustodyArms {
  readonly producer: string
  readonly decoy: string
  readonly consumer: string
}

const isWindowed = (e: HostTranscriptEntry): boolean => {
  const span = clockSpanOf(e)
  return typeof span === 'object' && 'sent' in span
}

/** `a` provably completed before `b` was sent; an unwindowed arm never orders. */
const before = (a: HostTranscriptEntry, b: HostTranscriptEntry): boolean =>
  isWindowed(a) &&
  isWindowed(b) &&
  strictlyBeforeByHostOrder(clockArmOf(a), clockArmOf(b), legacyClockStrictlyBefore)

/** A write that may have changed state: only a whole, uncut 401 / 403 proves it did not land. */
const mayHaveLanded = (log: HostFactLog, e: HostTranscriptEntry): boolean =>
  stepMayMutate(e.step) &&
  !(
    isHttpAuthDenied(e.step.status) &&
    !carriesBrokerCutMark(e.step.responseHeaders) &&
    log.getExchange(e.exchangeId)?.responseSetCookieHeaderTruncated !== true
  )

/** Two attested principals the host proves distinct; anything unattested or caller-credentialed may be the same one. */
function provenDistinct(
  a: Readonly<HostArmIdentity> | undefined,
  b: Readonly<HostArmIdentity> | undefined,
): boolean {
  if (a?.kind !== 'attested' || b?.kind !== 'attested') return false
  const [p, q] = [a.principal, b.principal]
  if (p.kind === 'caller_principal' || q.kind === 'caller_principal') return false
  if (p.kind === 'persona' && q.kind === 'persona') return p.handle !== q.handle
  return p.kind !== q.kind
}

/** Whether the lineage names a jar state, or states that a bearer persona has no jar. */
const lineageAttests = (
  l: Readonly<JarLineage> | undefined,
  gap: 'no_jar' | 'no_persona',
): boolean =>
  l?.kind === 'unattested' ? l.reason === gap : l?.kind === 'attested' && gap === 'no_jar'

function custodyGapOf(log: HostFactLog, e: HostTranscriptEntry): SessionCustodyGap | null {
  if (!isWindowed(e)) return 'unwindowed'
  const fact = log.getExchange(e.exchangeId)
  const id = fact?.armIdentity
  if (id?.kind !== 'attested') return 'arm_identity_unattested'
  switch (id.principal.kind) {
    case 'persona':
      return lineageAttests(fact?.jarLineage, 'no_jar') ? null : 'jar_lineage_gap'
    case 'anonymous':
      if (id.atoms.length > 0) return 'arm_identity_unattested'
      return lineageAttests(fact?.jarLineage, 'no_persona') ? null : 'jar_lineage_gap'
    case 'caller_principal':
      return 'arm_identity_unattested'
    default:
      return assertNever(id.principal, 'arm principal')
  }
}

const poisoned = (cause: SessionPoisonCause, by: readonly string[]): SessionCustody | null => {
  const [first, ...rest] = by
  return first === undefined ? null : { kind: 'poisoned', cause, by: [first, ...rest] }
}

/** Poison outranks a gap and a gap outranks clean; an equal reading keeps the first. */
const outranks = (next: SessionCustody, known: SessionCustody): boolean =>
  known.kind === 'clean' || (known.kind === 'unattested' && next.kind === 'poisoned')

/** The custody stamps of every edge's arms (`ScopeEdits.sessionCustody`); the worst reading of a shared arm wins. */
export function chainSessionCustodyOf(
  log: HostFactLog,
  edges: readonly ChainCustodyArms[],
  acceptedWrites: ReadonlySet<string>,
): ReadonlyMap<string, SessionCustody> {
  const entries = log.toHostSignedTranscript().entries ?? []
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  const writes = entries.filter(e => mayHaveLanded(log, e))
  const out = new Map<string, SessionCustody>()
  const stamp = (id: string, custody: SessionCustody): void => {
    const known = out.get(id)
    if (known === undefined || outranks(custody, known)) out.set(id, custody)
  }
  const cleanOrGap = (e: HostTranscriptEntry): SessionCustody => {
    const reason = custodyGapOf(log, e)
    return reason === null ? { kind: 'clean' } : { kind: 'unattested', reason }
  }
  const identityOf = (id: string) => log.getExchange(id)?.armIdentity
  for (const { producer, decoy, consumer } of edges) {
    for (const id of [producer, consumer])
      if (acceptedWrites.has(id)) stamp(id, { kind: 'poisoned', cause: 'accepted_write', by: [id] })
    const [n, t] = [byId.get(decoy), byId.get(consumer)]
    if (n === undefined || t === undefined) continue
    const others = (self: string) => writes.filter(x => x.exchangeId !== self)
    const own = others(consumer).filter(
      x => x.exchangeId === producer && !provenDistinct(identityOf(producer), identityOf(consumer)),
    )
    const intervening = others(consumer).filter(
      x => x.exchangeId !== producer && !before(x, n) && !before(t, x),
    )
    const overlapping = others(decoy).filter(x => !before(x, n) && !before(n, x))
    const ids = (xs: readonly HostTranscriptEntry[]) => xs.map(x => x.exchangeId)
    stamp(
      consumer,
      poisoned('own_commit', ids(own)) ??
        poisoned('intervening_commit', ids(intervening)) ??
        cleanOrGap(t),
    )
    stamp(decoy, poisoned('intervening_commit', ids(overlapping)) ?? cleanOrGap(n))
  }
  return out
}
