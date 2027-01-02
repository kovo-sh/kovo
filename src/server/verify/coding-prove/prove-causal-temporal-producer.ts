/**
 * PGT-E4: the causal `temporal_revocation` host producer (`layer: verify`). The host assembles the id-addressed
 * `TemporalRevocationCausalRequest` from the round's role-tagged arms and its own producers; the kernel's
 * `evaluateCausalProof` (auth-lifecycle adapter over the causal evaluator) settles it:
 *  - the revocation arms: `revocationEvent` (revoke), `effectBefore` / `effectAfter` (the served-then-denied effect
 *    witness), `postRevokeReplay` (the probe), `anonControl` (the `anon_denied` control), and the revocation's closed
 *    `revocationScope` (2B-Pre-4k2: the `loginRepeat` sibling grant, the fresh-login pair, or the grant witnesses);
 *  - the probe's bounded effect: a write replay carrying exactly one 128-bit host `HostDeltaMint`, bracketed by the
 *    nearest served reads of the same target and the unique served create the target's entity binds to (the shared
 *    typed-delta codec producers of `prove-causal-authz-settlement.ts`); any other replay is G0's
 *    `read_replay_post_revoke` of its own pre-revoke read `ownBefore` (the kernel refuses a replay that is no read);
 *  - the round's complete fact ledger, and every other recorded write host-derived (never model-picked).
 * 2B-4: the kernel verdict is the round's only verdict (the legacy `evaluateTemporalRevocation` oracle is deleted):
 * every producer miss is an explicit `unarmed` refusal, and only an `evaluateCausalProof` discharge confirms.
 */
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type {
  TemporalCredentialAblation,
  TemporalRestartBoundary,
  TemporalRevocationCausalRequest,
} from '../../kernel/index.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { ablationArmIds, scopeArmIds } from '../replay/kis-causal-temporal.ts'
import {
  type CausalArming,
  causalMissRejection,
  type CausalUnarmed,
  otherLedgerWrites,
  settleCausalArming,
  unarmed,
} from './causal/producer-kit.ts'
import {
  probeDeltaMint,
  type TypedDeltaPathMiss,
  typedDeltaPathsOf,
} from './prove-causal-authz-settlement.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState, TemporalSubsetReads } from './prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'
import type { ConfirmedRoundReceipt } from './settlement-result.ts'

/** The round's own replay and anonymous control, once the host sent the replay again. */
export interface SupersededReplay {
  readonly replay: RecordedRoundExchange
  readonly anonControl: RecordedRoundExchange
}

/** What the host learned of the credentials a multi-credential replay needed (`prove-temporal-ablation.ts`). */
export type TemporalRoundAblation =
  /** Nothing: one credential, a round it cannot isolate, or no credential the replay needed. */
  | { readonly kind: 'none' }
  /** The replay needed `subset` alone: a fresh proof can show that part of the login revoked. */
  | { readonly kind: 'candidate'; readonly subset: TemporalSubsetReads }
  /** The ablation arms, and the replay (with its anonymous control) that settles in place of `superseded`. */
  | {
      readonly kind: 'sent'
      /** `null`: the round's own replay settles it. */
      readonly superseded: SupersededReplay | null
      readonly replay: RecordedRoundExchange
      /** The anonymous control of `replay`'s very request (the round's own, unless the request changed). */
      readonly anonControl: RecordedRoundExchange
      readonly credentials: TemporalCredentialAblation<RecordedRoundExchange>
    }

/** The round's revocation arms (each a distinct recorded exchange of the round). */
export interface TemporalCausalArms {
  readonly revoke: RecordedRoundExchange
  readonly servedBefore: RecordedRoundExchange
  readonly deniedAfter: RecordedRoundExchange
  readonly postRevokeReplay: RecordedRoundExchange
  readonly anonControl: RecordedRoundExchange
  /** G0's own served read of the replayed request before the revoke (`baselineAuthRead`). */
  readonly ownBefore: RecordedRoundExchange
  readonly revocationScope: TemporalRevocationCausalRequest['revocationScope']
  readonly credentialAblation: TemporalCredentialAblation<string>
  /** The replay the host sent again as `postRevokeReplay` (`null`: `postRevokeReplay` is the round's only one). */
  readonly superseded: SupersededReplay | null
  /** The host's cold restart between the refused replay and the served one (`null`: the round restarted nothing). */
  readonly restartBoundary: TemporalRestartBoundary<string> | null
}

/** The round facts a typed-delta producer reads: recorded exchanges, the complete fact ledger, the host delta mints. */
export interface CausalDeltaEffectRound {
  readonly exchanges: readonly RecordedRoundExchange[]
  readonly ledger: readonly RawFactExchangeInput[]
  readonly deltaMints: Iterable<HostDeltaMint>
}

/** Why a probe carrying a host delta mint arms no typed-delta effect. */
export type TypedDeltaUnarmedReason =
  | TypedDeltaPathMiss
  | 'delta_mint_ambiguous'
  | 'baseline_read_missing'
  | 'readback_missing'
  | 'create_missing'
  | 'create_ambiguous'

/** The causal arming of one revocation round: a named producer miss, or the kernel request. */
export type TemporalCausalArming = CausalArming<
  TypedDeltaUnarmedReason,
  TemporalRevocationCausalRequest
>

/** A round's cited typed-delta effect. */
export type CitedTypedDeltaEffect = Extract<
  TemporalRevocationCausalRequest['effect'],
  { readonly kind: 'typed_state_delta' }
>

/** The typed-delta arming of one probe: no host mint (no bounded effect), a named producer miss, or the effect. */
export type TypedDeltaEffectArming =
  | { readonly kind: 'not_applicable' }
  | CausalUnarmed<TypedDeltaUnarmedReason>
  | { readonly kind: 'armed'; readonly effect: CitedTypedDeltaEffect }

const served = (ex: RecordedRoundExchange): boolean => ex.status >= 200 && ex.status < 300
const isRead = (ex: RecordedRoundExchange): boolean => isBodilessReadMethod(ex.method.toUpperCase())
const sameTarget = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.origin === b.origin && a.path === b.path

/**
 * The bounded effect of a probe that is a served write carrying exactly one host delta mint (shared by the causal
 * producers whose probe is a host-minted write). The typed round's owner reads are the nearest served reads of the
 * probe's own target around it; the create is the unique earlier served write whose response the probe's target
 * entity binds to. `named` arms (the producer's role arms) are never effect arms; every other write is `otherWrites`.
 */
export function typedDeltaEffectOf(
  round: CausalDeltaEffectRound,
  probe: RecordedRoundExchange,
  named: ReadonlySet<string>,
): TypedDeltaEffectArming {
  const mint = probeDeltaMint(round.deltaMints, probe)
  if (mint === null) return { kind: 'not_applicable' }
  if (mint === 'delta_mint_ambiguous') return unarmed(mint)
  const free = [...round.exchanges]
    .sort((a, b) => a.seq - b.seq)
    .filter(e => !named.has(e.exchangeId) && e.exchangeId !== probe.exchangeId && served(e))
  const baseline = free.filter(e => e.seq < probe.seq && isRead(e) && sameTarget(e, probe)).at(-1)
  const readback = free.find(e => e.seq > probe.seq && isRead(e) && sameTarget(e, probe))
  if (baseline === undefined) return unarmed('baseline_read_missing')
  if (readback === undefined) return unarmed('readback_missing')
  const bound = free
    .filter(e => e.seq < baseline.seq && !isRead(e))
    .map(create => ({
      create,
      paths: typedDeltaPathsOf({ probe, create, baseline, readback }, mint),
    }))
  const hits = bound.filter(b => typeof b.paths !== 'string')
  const [only] = hits
  if (only === undefined || typeof only.paths === 'string') {
    const last = bound.at(-1)?.paths
    return unarmed(typeof last === 'string' ? last : 'create_missing')
  }
  if (hits.length > 1) return unarmed('create_ambiguous')
  const effectNamed = new Set([
    ...named,
    probe.exchangeId,
    only.create.exchangeId,
    baseline.exchangeId,
    readback.exchangeId,
  ])
  return {
    kind: 'armed',
    effect: {
      kind: 'typed_state_delta',
      create: only.create.exchangeId,
      entityPath: only.paths.entityPath,
      fieldPath: only.paths.fieldPath,
      hostMints: [mint],
      rounds: [
        {
          mintId: mint.mintId,
          baseline: baseline.exchangeId,
          write: probe.exchangeId,
          readback: readback.exchangeId,
        },
      ],
      otherWrites: otherLedgerWrites(round.ledger, effectNamed),
    },
  }
}

/**
 * {@link typedDeltaEffectOf} of a replay the host sent more than once (`copies`: the one it superseded, or the one with
 * part of the login): each write is a delta of the one created entity, so the effect cites a round for each, in host
 * order. Every copy is `named`: none is the entity's create, nor a stray write in another's window.
 */
function replayedDeltaEffectOf(
  round: CausalDeltaEffectRound,
  probe: RecordedRoundExchange,
  copies: readonly RecordedRoundExchange[],
  named: ReadonlySet<string>,
): TypedDeltaEffectArming {
  const own = typedDeltaEffectOf(round, probe, named)
  if (own.kind !== 'armed') return own
  const writes = [...copies, probe].sort((a, b) => a.seq - b.seq)
  const effects = writes.flatMap(write => {
    const armed = write === probe ? own : typedDeltaEffectOf(round, write, named)
    return armed.kind === 'armed' && armed.effect.create === own.effect.create ? [armed.effect] : []
  })
  return {
    kind: 'armed',
    effect: {
      ...own.effect,
      hostMints: effects.flatMap(e => e.hostMints),
      rounds: effects.flatMap(e => e.rounds),
    },
  }
}

/**
 * Arms the causal request of a revocation round: a write replay carrying a host delta mint cites its typed-delta effect;
 * every other replay is G0's `read_replay_post_revoke` of `ownBefore`.
 */
export function buildTemporalRevocationCausalRequest(
  round: CausalDeltaEffectRound,
  arms: TemporalCausalArms,
): TemporalCausalArming {
  const probe = arms.postRevokeReplay
  const { revocationScope, credentialAblation, superseded, restartBoundary, ...core } = arms
  // The boundary's own arms stay unnamed: one of them that writes is another write of the round.
  const named = new Set([
    ...Object.values(core).map(a => a.exchangeId),
    ...scopeArmIds(revocationScope),
    ...ablationArmIds(credentialAblation),
    // The replay and control the host sent again. The kernel reads the ledger itself: it adds back to the other writes
    // a replay that was a write and is no cited round, and a control that was no refusal.
    ...(superseded === null
      ? []
      : [superseded.replay.exchangeId, superseded.anonControl.exchangeId]),
  ])
  const alone =
    credentialAblation.kind === 'isolated_subset' ? credentialAblation.replaySubset : null
  const copies = round.exchanges.filter(
    e => e.exchangeId === superseded?.replay.exchangeId || e.exchangeId === alone,
  )
  const typed = replayedDeltaEffectOf(round, probe, copies, named)
  if (typed.kind === 'unarmed') return typed
  const effect: TemporalRevocationCausalRequest['effect'] =
    typed.kind === 'armed'
      ? typed.effect
      : {
          kind: 'read_replay_post_revoke',
          ownBefore: arms.ownBefore.exchangeId,
          replay: probe.exchangeId,
          otherWrites: otherLedgerWrites(round.ledger, named),
        }
  const request: TemporalRevocationCausalRequest = {
    family: 'temporal_revocation',
    ledger: round.ledger,
    revoke: arms.revoke.exchangeId,
    effectWitness: {
      kind: 'served_then_denied',
      servedBefore: arms.servedBefore.exchangeId,
      deniedAfter: arms.deniedAfter.exchangeId,
    },
    postRevokeReplay: probe.exchangeId,
    revocationScope,
    control: { kind: 'anon_denied', ctrl: arms.anonControl.exchangeId },
    effect,
    credentialAblation,
    ...(restartBoundary === null ? {} : { restartBoundary }),
    premises: [],
  }
  return { kind: 'armed', request }
}

/**
 * Settles a revocation round's causal request through `kernel.evaluateCausalProof` (KIS-tapped): the kernel verdict is
 * relayed verbatim (a miss as its typed UNSAT), and an unarmed round is a named host refusal, never a confirmation.
 */
export function settleTemporalRevocationCausal(
  core: ProveHostCore,
  state: RoundState,
  arms: TemporalCausalArms,
  pathTemplate: string | undefined,
  receipt: ConfirmedRoundReceipt,
): RoundExecutionResult {
  const round = {
    exchanges: state.exchanges,
    ledger: roundFactExchanges(core, state),
    // Read once per replay (an iterator would be spent after the first).
    deltaMints: [...state.deltaMints.values()],
  }
  const settled = settleCausalArming(
    core,
    { scope: 'causal_temporal', refusal: 'rejected' },
    buildTemporalRevocationCausalRequest(round, arms),
  )
  if (settled.kind === 'unarmed')
    return rejectedSettlement(
      pathTemplate,
      'temporal_revocation_causal_unarmed',
      `the causal temporal_revocation request is unarmed (${settled.reason})`,
      'temporal_revocation',
    )
  const { result } = settled
  return result.ok
    ? confirmedSettlement(result.verdict, pathTemplate, 'confirmed', receipt)
    : causalMissRejection(pathTemplate, result, 'temporal_revocation')
}
