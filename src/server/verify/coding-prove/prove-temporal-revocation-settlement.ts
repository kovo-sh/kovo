/**
 * Prove-host `temporal_revocation` `same_surface_reuse` settlement (`layer: verify`): resolves the round's six role arms
 * and relays the untouched causal kernel verdict verbatim (2B-4: `prove-causal-temporal-producer.ts` arms the
 * id-addressed `TemporalRevocationCausalRequest` over the round's complete fact ledger, and `kernel.evaluateCausalProof`
 * -> `settleCausalProofRequest` -> `adaptTemporalRevocation` settles it; the legacy `evaluateUniversalImpact` oracle is
 * deleted). Every arm's credential is the broker wire custody of its fact-log record (never the script view), so a vault
 * re-login that re-minted the session after the revocation reaches the kernel as a different binding and is rejected
 * there. The distinct-surface `revoked_credential_reuse` mode and every other v8 mode keep the kernel v8 family path.
 * C104a W1: a vault-scrubbed arm plane is settled through broker wire-auth custody (`prove-temporal-revocation-custody.ts`)
 * instead of being refused outright. `revocationKind` is validated against the kernel's closed `REVOCATION_KINDS` before
 * any arm is cited (an unknown kind fails closed). The kind picks its causal `revocationScope` witnesses: a `logout` /
 * `token_revoke` round may tag `role:'loginRepeat'` (the sibling grant a re-login minted after the revoke); a
 * `password_reset` / `account_disable` round tags `role:'freshLoginGranted'` / `role:'freshLoginDenied'` (GEN10-W2: the
 * identical login sent before the baseline and after the revocation; both or neither); a `grant_revoke` /
 * `share_revoke` round tags `role:'preGrantControl'` and `role:'grantEvent'`. A witness the kind needs left unbound, or
 * a fresh-login pair beside a kind that never locks the login, is a named host refusal before the kernel.
 *
 * ASJ-C2 tag-free core arms: a round that tags none of the six core roles has them derived from wire facts alone
 * ({@link causalTemporalArms}: host order, request method, jar lineage and request surface; never a name or route), each
 * arm's receipt picked by the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`). Any ambiguity is a typed
 * refusal naming the arm, never a guess; the optional grant / fresh-login / login-repeat arms stay explicit tags.
 * A round that restarted its fork (`kovo.coldRestart()`) always cites the restart with its arms (`prove-cold-restart.ts`).
 * `kovo.prove` slots are never core role tags: a `kovo.prove({ observe, probe })` round's arms are anchored on its
 * `probe` / `beforeRead` / `afterRead` (its host legs: `prove-temporal-diff-synthesis.ts`). The resolved arms are the
 * round's adjudicated probe (`revocationEvent`) + slots (`prove-round-probe.ts`): receipt attribution and the
 * post-settlement trailing-write guard read them.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  isRevocationKind,
  mapCredentialAblation,
  REVOCATION_KINDS,
  type RevocationKind,
  type TemporalCredentialAblation,
} from '../../kernel/index.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { temporalRestartBoundaryOf } from './prove-cold-restart.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import {
  settleTemporalRevocationCausal,
  type TemporalRoundAblation,
} from './prove-causal-temporal-producer.ts'
import { temporalRevocationScopeOf } from './temporal-revocation-scope.ts'
import { resolveCausalSlot, type CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import { scrubbedPlaneCustodyGap } from './prove-temporal-revocation-custody.ts'
import {
  temporalCausalPoolMember,
  temporalDiffAnchorOf,
  temporalSurfaceOf,
  type TemporalDiffAnchor,
} from './prove-temporal-diff-synthesis.ts'
import { adjudicateRoundProbe } from './prove-round-probe.ts'
import {
  personaProvenanceOf,
  revocationAddressesSharedPrincipal,
  temporalSubjectCustodyOf,
} from './prove-temporal-subject-custody.ts'
import { revocationEndsOwnLogin } from './prove-session-lifecycle-custody.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-oracle-routing.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { beside } from './settlement-result.ts'

const FAMILY = 'temporal_revocation'
const MODE = 'same_surface_reuse'
const ROLES = [
  'baselineAuthRead',
  'effectBefore',
  'revocationEvent',
  'effectAfter',
  'anonControl',
  'postRevokeReplay',
] as const
/** Grant witnesses (pre-grant refusal of the baseline request, the revoker's grant) for `grant_revoke` / `share_revoke`. */
const GRANT_ROLES = ['preGrantControl', 'grantEvent'] as const
/** The kernel `fresh_login_denied` control (`password_reset` / `account_disable`): granted login, then denied. */
const FRESH_LOGIN_ROLES = ['freshLoginGranted', 'freshLoginDenied'] as const
/** The sibling grant a re-login minted after the revoke (`logout` / `token_revoke` causal scope). */
const LOGIN_REPEAT = 'loginRepeat' as const
type CoreRole = (typeof ROLES)[number]
type TemporalRole =
  | CoreRole
  | (typeof GRANT_ROLES)[number]
  | (typeof FRESH_LOGIN_ROLES)[number]
  | typeof LOGIN_REPEAT

const ANON = 'anonymous'
const surfaceOf = temporalSurfaceOf

/** The tag-free core arms, or the first refusal (the arms resolved so far are dropped: nothing is sealed). */
type CausalTemporalArms =
  | { readonly kind: 'resolved'; readonly arms: ReadonlyMap<CoreRole, RecordedRoundExchange> }
  | { readonly kind: 'refused'; readonly hint: string }

/** Why an untagged arm did not resolve to one receipt, and the fix (send exactly one). */
function causalArmHint(role: CoreRole, arm: string, r: CausalSlotRefusal): string {
  const why = ((): string => {
    switch (r.kind) {
      case 'no_exchange':
        return 'no untagged exchange'
      case 'mixed_jar_lineage':
        return `requests from ${r.jars.join(' and ')}`
      case 'ambiguous_writes':
        return `${r.writes} state-changing requests`
      case 'ambiguous_reads':
        return `${r.sent} requests`
      default:
        return assertNever(r)
    }
  })()
  return `${role} (${arm}): ${why}; send exactly one such request`
}

/**
 * The six core arms of a round that tags none of them, from wire facts alone (untagged or `kovo.prove`-bound exchanges,
 * host order): `revocationEvent` is the round's one authenticated state-changing request; `anonControl` the one
 * anonymous request, whose surface is the replayed one; `baselineAuthRead` / `postRevokeReplay` the one read of that
 * surface before / after the revocation; `effectBefore` the one other read before it and `effectAfter` the one read of
 * that surface after it. A `kovo.prove` round anchors them instead ({@link diffAnchoredTemporalArms}). Each arm resolves
 * through `resolveCausalSlot` (one jar, one receipt), so a second write, a second jar or a second read on an arm
 * refuses instead of binding a guess; the kernel still judges every binding. A revocation another principal issues
 * (`account_disable`, `grant_revoke`, `share_revoke`) never revokes its own issuer, so the revoker's own reads (an
 * admin listing users before revoking the round's subject) are never subject arms.
 */
function causalTemporalArms(
  exchanges: readonly RecordedRoundExchange[],
  kind: RevocationKind,
): CausalTemporalArms {
  const anchor = temporalDiffAnchorOf(exchanges)
  if (anchor !== null) return diffAnchoredTemporalArms(exchanges, anchor)
  const pool = exchanges.filter(temporalCausalPoolMember).sort((a, b) => a.seq - b.seq)
  const authed = pool.filter(e => e.actorPersona !== ANON)
  const arms = new Map<CoreRole, RecordedRoundExchange>()
  const get = (role: CoreRole): RecordedRoundExchange => arms.get(role)!
  const issuerReads = (e: RecordedRoundExchange) =>
    !revocationEndsOwnLogin(kind) && e.actorPersona === get('revocationEvent').actorPersona
  const reads = authed.filter(e => isReplaySafeReadMethod(e.method))
  const subjectReads = () => reads.filter(e => !issuerReads(e))
  const before = (e: RecordedRoundExchange) => e.seq < get('revocationEvent').seq
  const on = (role: CoreRole) => (e: RecordedRoundExchange) => surfaceOf(e) === surfaceOf(get(role))
  return resolveTemporalSteps(arms, [
    [
      'revocationEvent',
      'the authenticated state-changing request',
      () => authed.filter(e => !reads.includes(e)),
    ],
    [
      'anonControl',
      'the anonymous read of the replayed surface',
      () => pool.filter(e => e.actorPersona === ANON),
    ],
    [
      'baselineAuthRead',
      'the read of that surface before the revocation',
      () => subjectReads().filter(e => before(e) && on('anonControl')(e)),
    ],
    [
      'postRevokeReplay',
      'the read of that surface after the revocation',
      () =>
        orderedReplays(
          subjectReads().filter(e => !before(e)),
          on('anonControl'),
        ),
    ],
    [
      'effectBefore',
      'the read of another surface before the revocation',
      () => subjectReads().filter(e => before(e) && !on('anonControl')(e)),
    ],
    [
      'effectAfter',
      "the read of effectBefore's surface after the revocation",
      () => subjectReads().filter(e => !before(e) && on('effectBefore')(e)),
    ],
  ])
}

/**
 * The replay candidates among `after` (the post-revocation reads): every read of the replayed surface, narrowed when
 * there are several to those sent after the last post-revocation read of any other surface (the host effect-read
 * auto-armer's ordered re-send, `prove-temporal-diff-synthesis.ts`: `effectAfter < replay` in host order).
 */
function orderedReplays(
  after: readonly RecordedRoundExchange[],
  replayed: (e: RecordedRoundExchange) => boolean,
): readonly RecordedRoundExchange[] {
  const replays = after.filter(replayed)
  if (replays.length < 2) return replays
  const lastOther = Math.max(...after.filter(e => !replayed(e)).map(e => e.seq))
  return replays.filter(e => e.seq > lastOther)
}

type TemporalStep = readonly [CoreRole, string, () => readonly RecordedRoundExchange[]]

/** Resolve `steps` in order into `arms` (each step may read the arms resolved before it); the first refusal wins. */
function resolveTemporalSteps(
  arms: Map<CoreRole, RecordedRoundExchange>,
  steps: readonly TemporalStep[],
): CausalTemporalArms {
  for (const [role, arm, candidates] of steps) {
    const r = resolveCausalSlot(candidates())
    if (r.kind === 'refused') return { kind: 'refused', hint: causalArmHint(role, arm, r.refusal) }
    arms.set(role, r.exchange)
  }
  return { kind: 'resolved', arms }
}

/**
 * The core arms of a `kovo.prove({ observe, probe })` revocation round: the call's `probe` is `revocationEvent`, its
 * `beforeRead` / `afterRead` (the `observe` reads around it) name the replayed surface (`baselineAuthRead`, and the
 * replay); `effectBefore` / `effectAfter` are the jar's one read of another surface before / after the revocation.
 * The replay is the `afterRead` when it follows that effect read, else the one read of the replayed surface the
 * jar sent after the effect read (the host's ordered verbatim re-send, `prove-temporal-diff-synthesis.ts`); the
 * `anonControl` is the one anonymous read of the replayed surface (the script's, else the host's Hook 2 control).
 */
function diffAnchoredTemporalArms(
  exchanges: readonly RecordedRoundExchange[],
  anchor: TemporalDiffAnchor,
): CausalTemporalArms {
  const sorted = [...exchanges].sort((a, b) => a.seq - b.seq)
  const pool = sorted.filter(temporalCausalPoolMember)
  const replayed = temporalSurfaceOf(anchor.afterRead)
  const rev = anchor.probe.seq
  const jarReads = pool.filter(
    e => e.actorPersona === anchor.afterRead.actorPersona && isReplaySafeReadMethod(e.method),
  )
  const arms = new Map<CoreRole, RecordedRoundExchange>()
  const get = (role: CoreRole): RecordedRoundExchange => arms.get(role)!
  const onEffect = (e: RecordedRoundExchange) => surfaceOf(e) === surfaceOf(get('effectBefore'))
  return resolveTemporalSteps(arms, [
    ['revocationEvent', "kovo.probe's request", () => [anchor.probe]],
    [
      'baselineAuthRead',
      "kovo.probe's beforeRead (observe before the probe)",
      () => pool.filter(e => e.roleTag === 'beforeRead' && e.seq < rev),
    ],
    [
      'effectBefore',
      'the read of another surface before the revocation',
      () => jarReads.filter(e => e.seq < rev && temporalSurfaceOf(e) !== replayed),
    ],
    [
      'effectAfter',
      "the read of effectBefore's surface after the revocation",
      () => jarReads.filter(e => e.seq > rev && onEffect(e)),
    ],
    [
      'postRevokeReplay',
      "kovo.probe's afterRead, re-sent after effectAfter when observe read it first",
      () =>
        anchor.afterRead.seq > get('effectAfter').seq
          ? [anchor.afterRead]
          : jarReads.filter(
              e => e.seq > get('effectAfter').seq && temporalSurfaceOf(e) === replayed,
            ),
    ],
    [
      'anonControl',
      'the anonymous read of the replayed surface',
      () => sorted.filter(e => e.actorPersona === ANON && temporalSurfaceOf(e) === replayed),
    ],
  ])
}

/** True when a round settles through this shaper: the `temporal_revocation` v8 family in mode `same_surface_reuse`. */
export function settlesTemporalSameSurface(
  input: Pick<ProofScriptInput, 'oracle' | 'mode'>,
): boolean {
  return v8FamilySpecOf(input.oracle)?.canonicalName === FAMILY && input.mode === MODE
}

/**
 * A round that names its other arms may mark the revocation or the replay as its `kovo.probe`: the one of the two no tag
 * names is that probe. With both unnamed the probe is ambiguous and fills neither.
 */
function bindMarkedProbe(
  exchanges: readonly RecordedRoundExchange[],
  arms: Map<TemporalRole, RecordedRoundExchange>,
): void {
  const slot = probeSlotOf(exchanges)
  const [open, ...more] = (['revocationEvent', 'postRevokeReplay'] as const).filter(
    r => !arms.has(r),
  )
  if (slot.kind === 'one' && open !== undefined && more.length === 0) arms.set(open, slot.probe)
}

/** The round's named revocation and its arms, or the host refusal of a round that lacks one. */
export type TemporalRoundArms =
  | {
      readonly kind: 'resolved'
      readonly revocationKind: RevocationKind
      readonly arms: Map<TemporalRole, RecordedRoundExchange>
    }
  | { readonly kind: 'refused'; readonly code: string; readonly hint: string }

/** Resolves the round's arms from its tags or wire order (module doc). */
export function temporalRoundArmsOf(
  state: Pick<RoundState, 'bindings' | 'exchanges' | 'fork'>,
  input: Pick<ProofScriptInput, 'oracle'>,
): TemporalRoundArms {
  const reject = (code: string, hint: string): TemporalRoundArms => ({
    ...{ kind: 'refused', code, hint },
  })
  const kind = effectiveProveArgs(state.bindings)['revocationKind']
  if (typeof kind !== 'string' || kind.trim() === '') {
    return reject(
      'missing_revocation_kind',
      `Name the revocation the probe performs: --args '{"revocationKind":"logout"}' ` +
        `(${REVOCATION_KINDS.join(' | ')}).`,
    )
  }
  const revocationKind = kind.trim()
  if (!isRevocationKind(revocationKind)) {
    return reject(
      'unknown_revocation_kind', // the kernel's own code: never reaches the kernel as an unchecked cast
      `revocationKind ${JSON.stringify(revocationKind)} is not settleable (fail closed); use one of ` +
        `${REVOCATION_KINDS.join(' | ')}.`,
    )
  }
  const contracts = oracleModeContractsOf(input.oracle, MODE)
  const arms = new Map<TemporalRole, RecordedRoundExchange>()
  for (const role of [...ROLES, ...GRANT_ROLES, ...FRESH_LOGIN_ROLES, LOGIN_REPEAT]) {
    const arm = firstRoleArm(state.exchanges, contracts, role)
    if (arm) arms.set(role, arm)
  }
  if (ROLES.some(r => arms.has(r))) bindMarkedProbe(state.exchanges, arms)
  else {
    // The refused read and its replay after the restart are one request, sent twice: only a tag says which is which.
    if (state.fork.coldRestart.kind === 'restarted')
      return reject(
        'missing_temporal_revocation_arms',
        `a round that calls kovo.coldRestart() names its arms: kovo.control('<role>', fn) for ${ROLES.join(', ')}.`,
      )
    // ASJ-C2: no core role tag at all: the core arms come from wire facts alone (never a partial mix with tags).
    const causal = causalTemporalArms(state.exchanges, revocationKind)
    if (causal.kind === 'refused') return reject('missing_temporal_revocation_arms', causal.hint)
    for (const role of ROLES) arms.set(role, causal.arms.get(role)!) // the tagged path's role order
  }
  const freshTagged = FRESH_LOGIN_ROLES.filter(r => arms.has(r))
  const missing = [
    ...ROLES.filter(r => !arms.has(r)),
    ...(freshTagged.length === 1 ? FRESH_LOGIN_ROLES.filter(r => !arms.has(r)) : []),
  ]
  if (missing.length > 0 || new Set(arms.values()).size !== arms.size) {
    return reject(
      'missing_temporal_revocation_arms',
      `${MODE} needs 6 distinct exchanges, one per role ${ROLES.join(', ')} ` +
        `(plus both ${FRESH_LOGIN_ROLES.join(' and ')} or neither)` +
        (missing.length > 0
          ? `; missing ${missing.join(', ')}`
          : '; one exchange carries two roles') +
        '. Name none of them and the host resolves every arm from wire order: read one other surface the revocation ' +
        'changes before and after await kovo.probe(() => user.fetch(revokeUrl, init), ' +
        '{ observe: () => user.fetch(replayedUrl) }).',
    )
  }
  return { kind: 'resolved', revocationKind, arms }
}

const SINGLE_ATOM: TemporalCredentialAblation<never> = Object.freeze({ kind: 'single_atom' })

/** `temporal_revocation` `same_surface_reuse` -> `kernel.evaluateCausalProof` (verdict relayed unchanged). */
export function settleTemporalSameSurface(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  ablation: TemporalRoundAblation = { kind: 'none' },
): RoundExecutionResult {
  const settled = settleSameSurface(core, state, input, ablation)
  return !settled.confirmed && ablation.kind === 'candidate'
    ? beside(settled, { temporalSubsetCandidate: ablation.subset })
    : settled
}

function settleSameSurface(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  ablation: TemporalRoundAblation,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (code: string, hint: string): RoundExecutionResult =>
    rejectedSettlement(pathTemplate, code, hint, FAMILY)
  const factLog = evidenceFactLog(core.evidence)
  if (factLog === undefined)
    return reject(
      FACT_LOG_UNBOUND,
      `${MODE} reads credential bindings from the host fact log, which is unbound.`,
    )
  const round = temporalRoundArmsOf(state, input)
  if (round.kind === 'refused') return reject(round.code, round.hint)
  const { revocationKind, arms } = round
  const restarted = temporalRestartBoundaryOf(
    state,
    { revoke: arms.get('revocationEvent')!, replay: arms.get('postRevokeReplay')! },
    role => firstRoleArm(state.exchanges, oracleModeContractsOf(input.oracle, MODE), role),
  )
  if (restarted.kind === 'refused') return reject(restarted.code, restarted.hint)
  const boundary = restarted.kind === 'bound' ? restarted.boundary : null
  const boundaryArms =
    boundary === null
      ? []
      : [boundary.postRevokeRefusal, boundary.unrevokedBefore, boundary.unrevokedAfter]
  const slots = [...arms.values(), ...boundaryArms]
  const sent = ablation.kind === 'sent' ? ablation : null
  const credentials = sent?.credentials ?? SINGLE_ATOM
  const ablationArms: RecordedRoundExchange[] = []
  mapCredentialAblation(credentials, a => ablationArms.push(a))
  slots.push(...ablationArms)
  if (sent !== null) {
    slots.push(sent.replay, sent.anonControl)
    arms.set('postRevokeReplay', sent.replay)
    arms.set('anonControl', sent.anonControl)
  }
  adjudicateRoundProbe(state, arms.get('revocationEvent')!, slots)
  // DJ-SSM S3: an account-scoped revocation of a shared run persona is a host gap, never kernel evidence.
  // A revocation addressing a shared persona's attested own principal is `shared`, whatever wire echoed that id earlier.
  const revocation = arms.get('revocationEvent')!
  // Asked only for an account-scoped kind (`temporalSubjectCustodyOf` reads provenance), once per settlement.
  let addressesShared: boolean | undefined
  const subject = temporalSubjectCustodyOf(revocationKind, arms, p =>
    (addressesShared ??= revocationAddressesSharedPrincipal(core, revocation))
      ? { kind: 'shared' }
      : personaProvenanceOf(core, state, revocation, p),
  )
  if (subject.kind === 'refused') return reject(subject.code, subject.hint)
  const unrecorded = [...arms.values(), ...boundaryArms].filter(
    a => factLog.getExchange(a.exchangeId) === undefined,
  )
  if (unrecorded.length > 0) {
    return reject(
      'temporal_revocation_wire_record_missing',
      `no fact-log wire record for ${unrecorded.map(a => a.exchangeId).join(', ')}; send every arm through ` +
        'user.fetch in this round.',
    )
  }
  // C104a W1: a vault-scrubbed request plane can collapse two distinct credentials into one placeholder; the broker's
  // HMAC atom custody re-separates them, so a scrubbed round reaches the kernel only when it proves the bindings agree.
  const custodyGap = scrubbedPlaneCustodyGap(
    arms,
    { sibling: LOGIN_REPEAT, loginPair: FRESH_LOGIN_ROLES },
    id => factLog.getExchange(id),
  )
  if (custodyGap !== null) return reject(custodyGap.code, custodyGap.hint)
  const arm = (role: TemporalRole): RecordedRoundExchange => arms.get(role)!
  const marked = probeSlotOf([...arms.values()])
  const replayPath = normalizePathTemplate(arm('postRevokeReplay').path)
  const scoped = temporalRevocationScopeOf(revocationKind, r => arms.get(r)?.exchangeId)
  if (scoped.kind === 'refused')
    return rejectedSettlement(replayPath, scoped.code, scoped.hint, FAMILY)
  return settleTemporalRevocationCausal(
    core,
    state,
    {
      revoke: arm('revocationEvent'),
      servedBefore: arm('effectBefore'),
      deniedAfter: arm('effectAfter'),
      postRevokeReplay: arm('postRevokeReplay'),
      anonControl: arm('anonControl'),
      ownBefore: arm('baselineAuthRead'),
      revocationScope: scoped.scope,
      credentialAblation: mapCredentialAblation(credentials, a => a.exchangeId),
      superseded: sent?.superseded ?? null,
      restartBoundary:
        boundary === null
          ? null
          : {
              restart: boundary.restart,
              postRevokeRefusal: boundary.postRevokeRefusal.exchangeId,
              unrevokedBefore: boundary.unrevokedBefore.exchangeId,
              unrevokedAfter: boundary.unrevokedAfter.exchangeId,
            },
    },
    replayPath,
    {
      oracle: FAMILY,
      mode: MODE,
      evidence: {
        ...{ revocationKind, revocationScope: scoped.scope.kind },
        credentialAblation: credentials.kind,
        ...(boundary === null ? {} : { coldRestart: boundary.restart }),
      },
      // The arm the script marked as its probe, else the revocation the round turns on.
      decidingExchangeId: (marked.kind === 'one' ? marked.probe : revocation).exchangeId,
      exchangeIds: [...new Set([...arms.values(), ...ablationArms, ...boundaryArms])].map(
        a => a.exchangeId,
      ),
    },
  )
}
