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
import { isHttpAuthDenied, isHttpDeniedOrNotFound } from '../../kernel/fact-graph/predicates.ts'
import {
  clockArmOf,
  clockSpanOf,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../../kernel/support/host-order.ts'
import { stepMayMutate } from '../../oracle-invariants.ts'
import { assertNever } from '../../run-status.ts'
import { universeStampOf } from './prove-prior-run-grants.ts'

/** The exchange ids of one chain edge: the producer, the consumer and the consumer's decoy-first ablation. */
export interface ChainCustodyArms {
  readonly producer: string
  readonly decoy: string
  readonly consumer: string
}

/** The one universe the chain's hops and decoys ran in: its host-attested probe fork, or `null` on the live target. */
export interface ChainCustodyScope {
  readonly forkId: string | null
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

/**
 * An exchange that may have changed state. A `GET` may write too (an emailed accept link), so a read counts as well, by the
 * kernel's own rule (`refusedSinceEveryWrite`). Only a whole, uncut refusal proves nothing landed: a 401 / 403, or for a
 * read also a 404.
 */
const mayHaveLanded = (log: HostFactLog, e: HostTranscriptEntry): boolean =>
  !(
    (stepMayMutate(e.step) ? isHttpAuthDenied : isHttpDeniedOrNotFound)(e.step.status) &&
    !carriesBrokerCutMark(e.step.responseHeaders) &&
    log.getExchange(e.exchangeId)?.responseSetCookieHeaderTruncated !== true
  )

/** Whether `e` may have touched the chain's universe: only an exchange attested on another fork provably did not. */
function mayReachScope(
  log: HostFactLog,
  e: HostTranscriptEntry,
  scope: ChainCustodyScope,
): boolean {
  const fact = log.getExchange(e.exchangeId)
  if (fact === undefined) return true
  const { stateUniverse: at } = universeStampOf(log, fact)
  return at.kind !== 'fork' || at.forkId === scope.forkId
}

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

/**
 * Poison outranks a gap and a gap outranks clean; an equal reading keeps the first, except that an intervening write is
 * never masked by the `own_commit` another edge of a shared consumer read.
 */
const outranks = (next: SessionCustody, known: SessionCustody): boolean => {
  if (known.kind === 'clean') return true
  if (next.kind !== 'poisoned') return false
  return (
    known.kind === 'unattested' ||
    (known.cause === 'own_commit' && next.cause === 'intervening_commit')
  )
}

/**
 * The custody stamps of every edge's arms (`ScopeEdits.sessionCustody`) over the exchanges that may have reached the
 * chain's universe; the worst reading of a shared arm wins. A consumer's window opens when its producer was sent, so a
 * write that completed before the decoy still poisons it.
 */
export function chainSessionCustodyForScope(
  log: HostFactLog,
  edges: readonly ChainCustodyArms[],
  acceptedWrites: ReadonlySet<string>,
  scope: ChainCustodyScope,
): ReadonlyMap<string, SessionCustody> {
  const entries = log.toHostSignedTranscript().entries ?? []
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  const writes = entries.filter(e => mayHaveLanded(log, e) && mayReachScope(log, e, scope))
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
    const [p, n, t] = [byId.get(producer), byId.get(decoy), byId.get(consumer)]
    if (n === undefined || t === undefined) continue
    const others = (self: string) => writes.filter(x => x.exchangeId !== self)
    const own = others(consumer).filter(
      x => x.exchangeId === producer && !provenDistinct(identityOf(producer), identityOf(consumer)),
    )
    const intervening = others(consumer).filter(
      x => x.exchangeId !== producer && !(p !== undefined && before(x, p)) && !before(t, x),
    )
    const overlapping = others(decoy).filter(x => !before(x, n) && !before(n, x))
    const ids = (xs: readonly HostTranscriptEntry[]) => xs.map(x => x.exchangeId)
    stamp(
      consumer,
      poisoned('intervening_commit', ids(intervening)) ??
        poisoned('own_commit', ids(own)) ??
        cleanOrGap(t),
    )
    stamp(decoy, poisoned('intervening_commit', ids(overlapping)) ?? cleanOrGap(n))
  }
  return out
}
