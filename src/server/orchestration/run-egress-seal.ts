/**
 * Seals a run's live target on the broker (`RequestBroker.bindRunEgressSeal`) before the run's first hop: until then the
 * broker refuses every hop of the run. `Execution` seals with each grant it builds (Phase 0, inline verify, retest), and
 * the run session seals again over the fork universe its proof rounds check out.
 */
import { assertNever } from '../../shared/run-status.ts'
import { wwwSiblingOrigin } from '../boundary/auth/auth-origin-admission.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { RunEgressSeal } from '../boundary/transport/live-egress-judge.ts'
import type { ForkabilityResolver } from '../core/ports/target-forkability.ts'
import type { LabRunner } from '../lab-runner.ts'
import { labRunAttachScope } from '../runtime/lab/lab-fork-adapter-attach.ts'
import type { Run } from '../store.ts'
import type { ProveForkUniversePort } from '../verify/coding-prove/prove-host-ports.ts'
import { labForkDbSnapshots, runForkUniverseBinding } from './run-fork-prewarm.ts'

type SealingBroker = Pick<RequestBroker, 'bindRunEgressSeal'>

/** The run's target: its first approved origin, as the prove host, the fork universe and the egress seal all name it. */
export function runPrimaryOriginOf(run: Pick<Run, 'candidates' | 'approved'>): string {
  const approved = run.candidates.find(c => run.approved.includes(c.id))
  return approved?.origin.toLowerCase() ?? run.candidates[0]?.origin ?? 'http://127.0.0.1'
}

/** What `universe` attests about the target; one that attests nothing never settles, so live writes stay closed. */
function forkabilityOf(universe: ProveForkUniversePort): ForkabilityResolver {
  switch (universe.kind) {
    case 'bound':
      return signal => universe.port.forkability(signal)
    case 'no_lab':
      return universe.forkability
    case 'unavailable':
      return async () => ({ kind: 'unsettled', fault: 'not_started', detail: universe.reason })
    default:
      return assertNever(universe, 'ProveForkUniversePort')
  }
}

/**
 * Every origin a hop of the run may reach as its target: the approved ones, the origins its personas sign in to and send
 * credentials to, their identity providers (whose token endpoint takes a refresh as a `POST`), and the `apex <-> www.` sibling of each, which a browser session follows as the same app
 * (`auth-origin-policy.ts`).
 */
function targetReachOf(
  approvedOrigins: readonly string[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): string[] {
  const signedInTo = [...personas.values()]
    .flatMap(({ originAllowlist, loginConfig }) => [
      ...originAllowlist,
      ...(loginConfig?.idpOrigins ?? []),
    ])
    .flatMap(entry => (URL.canParse(entry) ? [new URL(entry)] : []))
    .filter(url => url.protocol === 'https:' || url.protocol === 'http:')
  const named = [...approvedOrigins.map(origin => new URL(origin)), ...signedInTo].map(
    url => url.origin,
  )
  const siblings = named.flatMap(origin => wwwSiblingOrigin(origin) ?? [])
  return [...new Set([...named, ...siblings])]
}

/**
 * Seal `runId`'s live target ({@link targetReachOf}). `approvedOrigins`: the run's primary origin, then every other
 * approved one (repeats are fine). `personas`: the run's own, of which a disposable pool account is not shared. A `grant` seal bound after the run
 * session's adds its origins and personas and leaves the session's fork universe in charge.
 */
export function sealRunEgress(
  broker: SealingBroker,
  runId: string,
  target: {
    readonly authority: RunEgressSeal['authority']
    readonly approvedOrigins: readonly [primary: string, ...others: string[]]
    readonly personas: ReadonlyMap<string, ResolvedPersona>
    /** Read per judged write: a lab booted after the binding is the one that answers. */
    readonly forkUniverse: () => ProveForkUniversePort
  },
): void {
  const shared = new Set(
    [...target.personas]
      .filter(([, p]) => p.lifecycle !== 'round_owned_disposable')
      .map(([handle]) => handle),
  )
  broker.bindRunEgressSeal(runId, {
    authority: target.authority,
    approvedOrigins: targetReachOf(target.approvedOrigins, target.personas),
    sharedPersonas: shared,
    forkability: signal => forkabilityOf(target.forkUniverse())(signal),
  })
}

/** {@link sealRunEgress} for a grant built outside the run session, over the process's LabRunner. */
export function sealGrantEgress(
  broker: SealingBroker,
  labRunner: LabRunner,
  run: Run,
  personas: ReadonlyMap<string, ResolvedPersona>,
): void {
  const primaryOrigin = runPrimaryOriginOf(run)
  const approved = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  sealRunEgress(broker, run.id, {
    authority: 'grant',
    approvedOrigins: [primaryOrigin, ...approved],
    personas,
    forkUniverse: () => {
      const booted = labRunner.oobPeerTopologyFor(run.id) !== undefined
      const scope = labRunAttachScope(booted, primaryOrigin)
      return runForkUniverseBinding(labRunner, run.id, scope, labForkDbSnapshots)
    },
  })
}
