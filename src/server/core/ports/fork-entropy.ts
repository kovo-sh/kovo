/**
 * Where a universe's userspace randomness comes from (`layer: core`). A process that seeded its own generator (a JVM's or
 * OpenSSL's) before a VM snapshot replays the same draws in every clone of it, even once the guest kernel reseeded. Two
 * clones of one template then mint equal "random" ids and tokens, which proves nothing about how the target draws them.
 *
 * So Round 2, which decides whatever Round 1 may not decide alone, runs only on {@link DecisiveRound2Entropy}. The grade sits on the fork a checkout RETURNS:
 * a wrapper that drops its {@link ForkNeed} argument and answers with any fork fails `tsc`, where a dropped argument
 * alone would not.
 */
import type { HostEngineEndpoint } from './engine-endpoint.ts'
import { assertNever } from '../../../shared/run-status.ts'

declare const INDEPENDENT_BOOT_BRAND: unique symbol

type Restartability = 'restartable_container' | 'boot_only'

/** Its processes started for this universe alone. Only {@link independentBootOf} mints one. */
export interface IndependentBoot<R extends Restartability = Restartability> {
  readonly kind: 'independent_boot'
  /** The app container and the start of its current process: a restart is another boot. */
  readonly bootId: string
  readonly restartability: R
  readonly [INDEPENDENT_BOOT_BRAND]: true
}

/** Resumed from a VM snapshot: it shares every pre-snapshot userspace seed with the other clones of `templateId`. */
export interface TemplateClone {
  readonly kind: 'template_clone'
  readonly templateId: string
  readonly cloneId: string
  /** The `vmgenid` the clone resumed with: it reseeds the guest kernel, never a process that seeded itself before. */
  readonly vmgenidUuid: string
}

export type ForkEntropy =
  | IndependentBoot
  /** The live target: one long-running boot, never a copy. */
  | { readonly kind: 'canonical_live' }
  | TemplateClone

/** The only universes a deciding round may run on. */
export type DecisiveRound2Entropy = Exclude<ForkEntropy, { readonly kind: 'template_clone' }>

/** What a fork can be: the live target is no fork. */
export type CheckedOutForkEntropy = Exclude<ForkEntropy, { readonly kind: 'canonical_live' }>

/** What one checkout asks of its fork. */
export type ForkNeed =
  /** Fresh `S_0` state is enough. */
  | { readonly kind: 'fresh_state' }
  | {
      readonly kind: 'independent_boot'
      readonly why: 'round_two' | 'host_bound_sensor_or_fs_sentinel'
    }
  | { readonly kind: 'cold_restart_container' }

interface ForkProcessBoot {
  readonly bootId: string
  readonly containerId: string
  readonly pid: number
  /** Engine-reported start time, including sub-millisecond precision. */
  readonly startedAt: string
}

export type ForkColdRestartOutcome =
  | {
      readonly kind: 'restarted'
      readonly before: ForkProcessBoot
      readonly after: ForkProcessBoot
      /** Milliseconds on the host's monotonic clock. */
      readonly requestedAtMs: number
      readonly attestedAtMs: number
    }
  | { readonly kind: 'unsupported'; readonly reason: 'template_clone' | 'installed_copy' }
  | {
      readonly kind: 'unsupported'
      /** Other containers run in the app's network, which ends with its process: none of them would be reached again. */
      readonly reason: 'shared_network'
      /** Their live names. */
      readonly containers: readonly string[]
    }
  | {
      readonly kind: 'failed'
      readonly stage:
        | 'busy'
        | 'before'
        | 'stop'
        | 'start'
        | 'network'
        | 'boot'
        | 'ingress'
        | 'sensors'
        | 'health'
      readonly detail: string
    }
  | { readonly kind: 'aborted'; readonly detail: string }

/** Restart the host-owned app of this fork, in place. */
export type ForkColdRestartPort = (signal: AbortSignal) => Promise<ForkColdRestartOutcome>

/** `F` as a checkout for `N` serves it. */
export type ForkServing<N extends ForkNeed, F> = F & {
  readonly entropy: N extends { readonly kind: 'independent_boot' | 'cold_restart_container' }
    ? IndependentBoot
    : CheckedOutForkEntropy
}

/** What a fork port answers a checkout for `N` with: a fork of the grade it asked for, or the port's own `Refusal`. */
export type ForkCheckoutOutcome<N extends ForkNeed, F, Refusal> =
  | { readonly kind: 'forked'; readonly fork: ForkServing<N, F> }
  | Refusal

/** Whether a fork of `entropy` may serve `need`. */
export function entropyServes(entropy: ForkEntropy, need: ForkNeed): boolean {
  switch (need.kind) {
    case 'fresh_state':
      return entropy.kind !== 'canonical_live'
    case 'independent_boot':
      return entropy.kind === 'independent_boot'
    case 'cold_restart_container':
      return (
        entropy.kind === 'independent_boot' && entropy.restartability === 'restartable_container'
      )
    default:
      return assertNever(need)
  }
}

export const isDecisiveEntropy = (entropy: ForkEntropy): entropy is DecisiveRound2Entropy =>
  entropy.kind !== 'template_clone'

/** The template a fork's siblings share their seeds through (`null`: it booted on its own). */
export const templateIdOf = (entropy: CheckedOutForkEntropy): string | null =>
  entropy.kind === 'template_clone' ? entropy.templateId : null

/**
 * The boot of a container the HOST engine started: its id and `State.StartedAt`, as the engine reports them. Never the
 * host's own `boot_id`, which every container of the host shares, and never a guest engine's container: that one may
 * have been resumed with its VM. Throws when either is missing.
 */
export function independentBootOf<R extends Restartability>(
  container: {
    readonly engine: HostEngineEndpoint
    readonly containerId: unknown
    readonly startedAt: unknown
  },
  restartability: R,
): IndependentBoot<R> {
  const { containerId, startedAt } = container
  if (typeof containerId !== 'string' || containerId === '')
    throw new Error('fork boot identity: the engine named no container id')
  if (typeof startedAt !== 'string' || startedAt === '')
    throw new Error('fork boot identity: the engine named no container start')
  return Object.freeze({
    kind: 'independent_boot',
    bootId: `${containerId}@${startedAt}`,
    restartability,
  }) as IndependentBoot<R>
}
