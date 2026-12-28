/**
 * Who owns each host mint, and the run-wide exchanges that touch the probed object or its actor. Pure over recorded
 * host facts; importers read it through `wire-facts.ts`.
 */
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import type { HostCanaryPurpose } from '../../kernel/support/formatted-canary-custody.ts'
import type { KernelInputSnapshotV1, KisCanary, KisFact } from '../replay/kernel-input-snapshot.ts'
import { NO_DECLARED_ROUTES } from './declared-route-words.ts'
import { mayHaveReached, ranOnForeignFork } from './fork-universe-scope.ts'
import { decodedRequestOf } from './wire-request.ts'
import { statusMayHaveLanded, responseLeavesOf } from './wire-answer.ts'

/** The mint purpose of a prober's own mutation marker: proof of its write's effect, never of a restriction. */
export const EFFECT_MINT: HostCanaryPurpose = 'attacker_mutation'

/** `counterparty`: owned by another recorded principal; `own`: the actor's, or an effect marker; else unattributed. */
type MintCustody = 'counterparty' | 'own' | 'unattributed'

function mintCustodyOf(
  snapshot: KernelInputSnapshotV1,
  mint: KisCanary,
  probe: KisFact,
): MintCustody {
  if (mint.purpose === EFFECT_MINT || mint.ownerPersona === probe.actorPersona) return 'own'
  const recorded =
    snapshot.personas.some(p => p.handle === mint.ownerPersona) ||
    snapshot.facts.some(f => f.actorPersona === mint.ownerPersona)
  return recorded ? 'counterparty' : 'unattributed'
}

/**
 * The mints of the capsule by custody (`claims.victimCanary` without a mint record is unattributed). A planted marker several
 * personas hold is recorded once per holder: a value the actor holds too is its own, whoever else holds it.
 */
export function mintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): Map<string, MintCustody> {
  const out = new Map<string, MintCustody>()
  for (const mint of snapshot.canaries)
    if (mint.value !== '' && out.get(mint.value) !== 'own')
      out.set(mint.value, mintCustodyOf(snapshot, mint, probe))
  const victim = snapshot.claims.victimCanary
  if (typeof victim === 'string' && victim !== '' && !out.has(victim))
    out.set(victim, 'unattributed')
  return out
}

/** Every string a claim field other than `priorRunGrants` carries (a structural walk, never a key or value list). */
export function claimReferencedIds(snapshot: KernelInputSnapshotV1): Set<string> {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (typeof v === 'string') out.add(v)
    else if (Array.isArray(v)) for (const x of v) walk(x)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) walk(x)
  }
  for (const [key, value] of Object.entries(snapshot.claims))
    if (key !== 'priorRunGrants') walk(value)
  return out
}

/** Scalar leaves of a recorded request value (a JSON / form body, a query record), as text. */
function scalarsOf(value: unknown, out: Set<string>): void {
  if (typeof value === 'string' || typeof value === 'number') {
    if (value !== '') out.add(String(value).toLowerCase())
  } else if (Array.isArray(value)) for (const v of value) scalarsOf(v, out)
  else if (value !== null && typeof value === 'object')
    for (const v of Object.values(value)) scalarsOf(v, out)
}

/** The concrete ids a request names: its path segments that fold to `:id`, plus every decoded argument scalar. */
function namedIdsOf(f: KisFact): Set<string> {
  const out = new Set<string>()
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  f.path.split('/').forEach((seg, i) => {
    if (folded[i] === ':id') out.add(seg.toLowerCase())
  })
  scalarsOf(decodedRequestOf(f).args, out)
  return out
}

/** Whether a recorded exchange names, targets or returns the probe's actor, respectively an id the probe names. */
export interface ProbeReach {
  readonly actor: (f: KisFact) => boolean
  readonly object: (f: KisFact) => boolean
}

export function probeReachOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ProbeReach {
  const names =
    (wanted: ReadonlySet<string>) =>
    (f: KisFact): boolean => {
      const target = f.shareGrant?.target
      if (target && wanted.has(target.toLowerCase())) return true
      if ([...namedIdsOf(f)].some(id => wanted.has(id))) return true
      const leaves = responseLeavesOf(f)
      return (
        (leaves.kind === 'json' || leaves.kind === 'markup') &&
        [...leaves.leaves.values()].some(v => wanted.has(v))
      )
    }
  const actorIds = [probe.actorPersona, ...(snapshot.claims.probeIdentifiers ?? [])]
  return {
    actor: names(new Set(actorIds.flatMap(id => (id ? [id.toLowerCase()] : [])))),
    object: names(namedIdsOf(probe)),
  }
}

/** The run-wide exchanges (`claims.priorRunGrants`) no other claim field cites, split by whether the claim shows them. */
export interface PriorRunExchanges {
  /** Served state changes by a principal that touch the probed object or its actor (a possible active grant). */
  readonly touching: readonly KisFact[]
  /** Run-wide siblings with no recorded tie to the probe, or whose fork the probe never saw. */
  readonly unrelated: readonly KisFact[]
}

/**
 * Surfacing (never crediting): a run-wide state change that names an id the probe names, returns one, or names the
 * probe actor is shown to the attorney, whatever the kernel's reject code (so the brief never reveals that code).
 *
 * Forks of one snapshot hand out the same sequential ids, so a write on a fork the probe is attested off names another
 * object under the same id. It counts only when it may have handed a value to an exchange that is not itself foreign.
 */
export function priorRunExchangesOf(snapshot: KernelInputSnapshotV1): PriorRunExchanges {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const siblings = snapshot.facts.filter(f => runWide.has(f.exchangeId))
  if (probe === undefined) return { touching: [], unrelated: siblings }
  const reach = probeReachOf(snapshot, probe)
  const near = snapshot.facts.filter(f => !ranOnForeignFork(f, [probe]))
  // No route is declared here: a path word the foreign write showed counts as handed over (the write stays shown).
  const reachedProbe = (f: KisFact): boolean => mayHaveReached(f, near, NO_DECLARED_ROUTES)
  const touches = (f: KisFact): boolean => {
    if (!statusMayHaveLanded(f.status)) return false
    if (f.origin !== probe.origin) return false
    if (decodedRequestOf(f).isReadOperation && f.isShareOrGrantMutation !== true) return false
    return (reach.actor(f) || reach.object(f)) && reachedProbe(f)
  }
  const touching = siblings.filter(touches)
  const shown = new Set(touching)
  return { touching, unrelated: siblings.filter(f => !shown.has(f)) }
}
