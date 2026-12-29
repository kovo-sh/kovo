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

declare const INDEPENDENT_BOOT_BRAND: unique symbol

/** Its processes started for this universe alone. Only {@link independentBootOf} mints one. */
export interface IndependentBoot {
  readonly kind: 'independent_boot'
  /** The app container and the start of its current process: a restart is another boot. */
  readonly bootId: string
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

/** `F` as a checkout for `N` serves it. */
export type ForkServing<N extends ForkNeed, F> = F & {
  readonly entropy: N extends { readonly kind: 'independent_boot' }
    ? IndependentBoot
    : CheckedOutForkEntropy
}

/** What a fork port answers a checkout for `N` with: a fork of the grade it asked for, or the port's own `Refusal`. */
export type ForkCheckoutOutcome<N extends ForkNeed, F, Refusal> =
  | { readonly kind: 'forked'; readonly fork: ForkServing<N, F> }
  | Refusal

/** Whether a fork of `entropy` may serve `need`. */
export function entropyServes(entropy: CheckedOutForkEntropy, need: ForkNeed): boolean {
  return need.kind === 'fresh_state' || isDecisiveEntropy(entropy)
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
export function independentBootOf(container: {
  readonly engine: HostEngineEndpoint
  readonly containerId: unknown
  readonly startedAt: unknown
}): IndependentBoot {
  const { containerId, startedAt } = container
  if (typeof containerId !== 'string' || containerId === '')
    throw new Error('fork boot identity: the engine named no container id')
  if (typeof startedAt !== 'string' || startedAt === '')
    throw new Error('fork boot identity: the engine named no container start')
  return Object.freeze({
    kind: 'independent_boot',
    bootId: `${containerId}@${startedAt}`,
  }) as IndependentBoot
}
