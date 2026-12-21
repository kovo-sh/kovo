/**
 * PULSE11 host-brokered `403 -> privControl` read-only dominance pairing (`layer: verify`; candidate selection + host
 * sends only, the untouched kernel and resolver judge every pair).
 *
 * Elevated personas are kept out of exploration, so a probe persona's recorded `403` on a read route is rarely paired
 * with an outranking same-tenant `2xx` on the same request, and the live role-denial ledger holds no dominance witness
 * for the probe persona. {@link brokerDominancePair} replays the probe persona's already-recorded safe-method (`GET` /
 * `HEAD`) `403` reads on the probe's origin, as `GET`, under the outranking peer, through the same bound broker send
 * seam every other RBAC liveness read uses: the host records the real wire exchange into the ledger, which pairs it
 * (or not: a peer refused too is no denial witness, so nothing is minted). Never a mutating method, never the probe's
 * own path; one replay per `(origin, peer, path template)` per run; candidates closest to the probe's path go first and
 * the replay stops on the first `2xx`. The candidate set is bounded by the ledger's registered transcript ceiling
 * (`LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxTranscriptExchanges`); each send runs under the seam's registered budget.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { norm, pathSegs } from '../inline/live-dynamic-role-premises-helpers.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import { sendWithinBudget } from './prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The resolver's "no dominance pair for the probe persona" checks (a ledger pair is what each one lacks). */
export function isDominancePairMiss(r: DynamicPremiseUnresolvedReason | null): boolean {
  return (
    r === 'no_denial_witnesses' ||
    r === 'no_witness_for_probe_origin_tenant' ||
    r === 'no_witness_for_probe_persona' ||
    r === 'owner_does_not_outrank_probe'
  )
}

/** Outcome of one dominance-pair brokering pass. */
export type DominancePairOutcome =
  | { readonly kind: 'paired'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'no_candidates' }
  | { readonly kind: 'denied'; readonly sent: number }
  | { readonly kind: 'skipped'; readonly reason: 'seam_unavailable' | 'no_outranking_peer' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const dominancePairLabel = (o: DominancePairOutcome): string =>
  o.kind === 'skipped' ? `skipped.${o.reason}` : o.kind

/** `(origin, peer, template)` replays already sent, keyed on the run-scoped object (disposes with the run). */
const REPLAYED = new WeakMap<object, Set<string>>()

interface ReadObservation {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly status: number
}

const pathOnly = (pathAndQuery: string): string => pathAndQuery.split(/[?#]/, 1)[0] ?? ''
const templateOf = (pathAndQuery: string): string =>
  canonicalLeadOperationKey('GET', pathOnly(pathAndQuery))
const isSafeRead = (method: string): boolean => {
  const m = method.trim().toUpperCase()
  return m === 'GET' || m === 'HEAD'
}
const sharedPrefix = (a: readonly string[], b: readonly string[]): number => {
  let i = 0
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1
  return i
}

/** The run's recorded reads on the probe origin: the ledger's complete same-origin transcript plus the round. */
function observedReads(
  witnesses: ProveRoleWitnessPort,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): ReadObservation[] {
  const transcript = witnesses.kind === 'bound' ? witnesses.sameOriginExchanges(probe.origin) : null
  const ledgerHops = transcript?.kind === 'complete' ? transcript.exchanges : []
  return [
    ...ledgerHops.map(e => ({ ...e, persona: e.persona ?? '' })),
    ...exchanges.map(e => ({ ...e, persona: e.actorPersona })),
  ].filter(e => norm(e.origin) === norm(probe.origin))
}

/**
 * The probe persona's unpaired safe-read `403` requests, one per path template (probe's own path and every template an
 * outranking persona was already served `2xx` on excluded), closest to the probe's path first, then lexicographic.
 */
function dominanceCandidatesOf(
  reads: readonly ReadObservation[],
  probe: Pick<RecordedProveExchange, 'path' | 'actorPersona'>,
  outranksProbe: (persona: string) => boolean,
): readonly string[] {
  const member = norm(probe.actorPersona)
  const probeTemplate = templateOf(probe.path)
  const served = new Set(
    reads
      .filter(
        r =>
          isSafeRead(r.method) &&
          r.status >= 200 &&
          r.status <= 299 &&
          norm(r.persona) !== member &&
          outranksProbe(r.persona),
      )
      .map(r => templateOf(r.pathAndQuery)),
  )
  const byTemplate = new Map<string, string>()
  for (const r of reads) {
    const t = templateOf(r.pathAndQuery)
    if (
      norm(r.persona) !== member ||
      r.status !== 403 ||
      !isSafeRead(r.method) ||
      t === probeTemplate ||
      served.has(t)
    )
      continue
    const kept = byTemplate.get(t)
    if (kept === undefined || r.pathAndQuery < kept) byTemplate.set(t, r.pathAndQuery)
  }
  const probeSegs = pathSegs(probe.path)
  const closeness = (pq: string): number => sharedPrefix(pathSegs(pq), probeSegs)
  return [...byTemplate.values()].sort(
    (a, b) => closeness(b) - closeness(a) || (a < b ? -1 : a > b ? 1 : 0),
  )
}

/** Replay the probe persona's unpaired read `403`s as the outranking peer until one is served `2xx`. */
export async function brokerDominancePair(input: {
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
  readonly port: RbacMemberAlivePort
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  /** The first configured same-tenant persona that outranks the probe persona, else `null`. */
  readonly peer: string | null
  readonly outranksProbe: (persona: string) => boolean
}): Promise<DominancePairOutcome> {
  const { port, probe, peer } = input
  if (port.kind !== 'bound') return { kind: 'skipped', reason: 'seam_unavailable' }
  if (peer === null) return { kind: 'skipped', reason: 'no_outranking_peer' }
  const done = REPLAYED.get(input.runScope) ?? new Set<string>()
  REPLAYED.set(input.runScope, done)
  const keyOf = (pq: string): string =>
    JSON.stringify([norm(probe.origin), norm(peer), templateOf(pq)])
  const candidates = dominanceCandidatesOf(
    observedReads(input.roleWitnesses, probe, input.exchanges),
    probe,
    input.outranksProbe,
  ).filter(pq => !done.has(keyOf(pq)))
  if (candidates.length === 0) return { kind: 'no_candidates' }
  let sent = 0
  for (const pathAndQuery of candidates) {
    done.add(keyOf(pathAndQuery))
    const out = await sendWithinBudget(port.send, {
      origin: probe.origin,
      method: 'GET',
      pathAndQuery,
      credKey: peer,
      disableAutoReauth: true,
      followRedirects: false,
      quiesceMode: 'EXCLUSIVE_PROVE',
      timeoutMs: port.budgetMs(),
      completion: [],
    })
    if (out.kind === 'budget_exhausted') return out
    sent += 1
    if (out.exchange.status >= 200 && out.exchange.status <= 299)
      return { kind: 'paired', exchange: out.exchange }
  }
  return { kind: 'denied', sent }
}
