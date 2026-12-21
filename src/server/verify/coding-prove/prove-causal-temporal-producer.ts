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
import type { RevocationKind, TemporalRevocationCausalRequest } from '../../kernel/index.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { scopeArmIds } from '../replay/kis-causal-temporal.ts'
import {
  evaluateCausalProofWithKis,
  otherLedgerWrites,
  probeDeltaMint,
  typedDeltaPathsOf,
} from './prove-causal-authz-settlement.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'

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
}

/** The round facts a typed-delta producer reads: recorded exchanges, the complete fact ledger, the host delta mints. */
export interface CausalDeltaEffectRound {
  readonly exchanges: readonly RecordedRoundExchange[]
  readonly ledger: readonly RawFactExchangeInput[]
  readonly deltaMints: Iterable<HostDeltaMint>
}

/** The causal arming of one revocation round: a named producer miss, or the kernel request. */
export type TemporalCausalArming =
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: TemporalRevocationCausalRequest }

/** A round's cited typed-delta effect. */
export type CitedTypedDeltaEffect = Extract<
  TemporalRevocationCausalRequest['effect'],
  { readonly kind: 'typed_state_delta' }
>

/** The typed-delta arming of one probe: no host mint (no bounded effect), a named producer miss, or the effect. */
export type TypedDeltaEffectArming =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly effect: CitedTypedDeltaEffect }

const unarmed = (reason: string) => ({ kind: 'unarmed', reason }) as const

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
  if (only === undefined || typeof only.paths === 'string')
    return unarmed(
      typeof bound.at(-1)?.paths === 'string' ? `${bound.at(-1)!.paths}` : 'create_missing',
    )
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

type RevocationScope = TemporalRevocationCausalRequest['revocationScope']
/** The scope witness roles a round may bind beside its core arms. */
export type TemporalScopeRole =
  | 'loginRepeat'
  | 'freshLoginGranted'
  | 'freshLoginDenied'
  | 'preGrantControl'
  | 'grantEvent'

/** The round's closed scope, or the host refusal of a round whose bound witnesses the kind's scope cannot cite. */
export type TemporalScopeArming =
  | { readonly kind: 'scoped'; readonly scope: RevocationScope }
  | { readonly kind: 'refused'; readonly code: string; readonly hint: string }

/**
 * 2B-Pre-4k2: the round's closed revocation scope from its bound witness roles. A `logout` / `token_revoke` cites its
 * optional `loginRepeat` sibling grant; `password_reset` / `account_disable` need the fresh-login pair and
 * `grant_revoke` / `share_revoke` the grant witnesses (missing: refused). A fresh-login pair bound beside a kind that
 * never locks the account's login is a mislabelled arm, refused rather than silently dropped (GEN10-W2 parity).
 */
export function temporalRevocationScopeOf(
  kind: RevocationKind,
  id: (role: TemporalScopeRole) => string | undefined,
): TemporalScopeArming {
  const refused = (code: string, hint: string) => ({ kind: 'refused', code, hint }) as const
  const fresh = [id('freshLoginGranted'), id('freshLoginDenied')] as const
  switch (kind) {
    case 'logout':
    case 'token_revoke':
    case 'grant_revoke':
    case 'share_revoke':
      if (fresh.some(r => r !== undefined))
        return refused(
          'fresh_login_control_not_applicable',
          `a ${kind} never locks the account's login: bind freshLoginGranted / freshLoginDenied only on ` +
            'password_reset / account_disable.',
        )
      break
    case 'password_reset':
    case 'account_disable':
      break
    default:
      return assertNever(kind)
  }
  switch (kind) {
    case 'logout':
    case 'token_revoke':
      return {
        kind: 'scoped',
        scope: {
          kind: 'credential_revoke',
          revocation: kind,
          loginRepeat: id('loginRepeat') ?? null,
        },
      }
    case 'password_reset':
    case 'account_disable': {
      const [freshLoginGranted, freshLoginRejection] = fresh
      if (freshLoginGranted === undefined || freshLoginRejection === undefined)
        return refused(
          'fresh_login_denied_missing',
          `a ${kind} needs the identical login granted before the baseline and denied after the revocation: ` +
            'kovo.bind({ freshLoginGranted, freshLoginDenied }).',
        )
      const scope = {
        kind: 'credential_revoke',
        revocation: kind,
        freshLoginGranted,
        freshLoginRejection,
      } as const
      return { kind: 'scoped', scope }
    }
    case 'grant_revoke':
    case 'share_revoke': {
      const [preGrantControl, grantEvent] = [id('preGrantControl'), id('grantEvent')]
      if (preGrantControl === undefined || grantEvent === undefined)
        return refused(
          'grant_witness_missing',
          `a ${kind} needs the baseline request refused before the grant and the revoker's grant: ` +
            'kovo.bind({ preGrantControl, grantEvent }).',
        )
      return {
        kind: 'scoped',
        scope: { kind: 'grant_or_share_revoke', revocation: kind, preGrantControl, grantEvent },
      }
    }
    default:
      return assertNever(kind)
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
  const { revocationScope, ...core } = arms
  const named = new Set([
    ...Object.values(core).map(a => a.exchangeId),
    ...scopeArmIds(revocationScope),
  ])
  const typed = typedDeltaEffectOf(round, probe, named)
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
  receipt: Readonly<Record<string, unknown>>,
): RoundExecutionResult {
  const round = {
    exchanges: state.exchanges,
    ledger: roundFactExchanges(core, state),
    deltaMints: state.deltaMints.values(),
  }
  const arming = buildTemporalRevocationCausalRequest(round, arms)
  if (arming.kind === 'unarmed') {
    core.onCounter?.(`coding_prove.causal_temporal.unarmed.${arming.reason}`)
    return rejectedSettlement(
      pathTemplate,
      'temporal_revocation_causal_unarmed',
      `the causal temporal_revocation request is unarmed (${arming.reason})`,
      'temporal_revocation',
    )
  }
  const verdict = evaluateCausalProofWithKis(core, arming.request)
  if (verdict.ok) {
    core.onCounter?.('coding_prove.causal_temporal.confirmed')
    return confirmedSettlement(verdict.confirmed, pathTemplate, 'confirmed', receipt)
  }
  core.onCounter?.(`coding_prove.causal_temporal.rejected.${verdict.rejectCode}`)
  const u = verdict.unsat
  const miss = 'cause' in u ? `obligation:${u.code}` : `${u.kind}:${u.reason}`
  const hint = `causal ${verdict.rejectCode} (${miss}); next move: ${u.nextMove}`
  return rejectedSettlement(pathTemplate, verdict.rejectCode, hint, 'temporal_revocation')
}
