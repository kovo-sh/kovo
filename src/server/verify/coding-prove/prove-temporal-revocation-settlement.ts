/**
 * Prove-host `temporal_revocation` `same_surface_reuse` settlement (`layer: verify`): seals the round's six role arms
 * into Plane-1 host-witnessed exchanges and relays the untouched kernel `evaluateUniversalImpact` verdict verbatim.
 * Every arm's credential headers come from its fact-log wire record (never the script view), so a vault re-login that
 * re-minted the session after the revocation reaches the kernel as a different binding and is rejected there. The
 * distinct-surface `revoked_credential_reuse` mode and every other v8 mode keep the kernel v8 family path.
 * C104a W1: a vault-scrubbed arm plane is settled through broker wire-auth custody (`prove-temporal-revocation-custody.ts`)
 * instead of being refused outright. `revocationKind` is validated against the kernel's closed `REVOCATION_KINDS` before any arm is sealed (an unknown
 * kind fails closed); a `grant_revoke` / `share_revoke` round also seals its `role:'preGrantControl'` and
 * `role:'grantEvent'` arms (optional here; the kernel requires them for those kinds). PGT-E4: a round that also tags
 * the optional `role:'loginRepeat'` (the sibling grant a re-login minted after the revoke) arms the causal producer
 * (`prove-causal-temporal-producer.ts`), whose `kernel.evaluateCausalProof` miss vetoes a legacy confirmation.
 * GEN10-W2: a `password_reset` / `account_disable` round also tags `role:'freshLoginGranted'` / `role:'freshLoginDenied'`
 * (the identical login sent before the baseline and after the revocation); the pair is sealed together or not at all.
 *
 * ASJ-C2 tag-free core arms: a round that tags none of the six core roles has them derived from wire facts alone
 * ({@link causalTemporalArms}: host order, request method, jar lineage and request surface; never a name or route), each
 * arm's receipt picked by the tag-free causal slot resolver (`prove-causal-slot-resolver.ts`). Any ambiguity is a typed
 * refusal naming the arm, never a guess; the optional grant / fresh-login / login-repeat arms stay explicit tags.
 * `kovo.diff` slots are never core role tags: a `kovo.diff({ observe, probe })` round's arms are anchored on its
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
  REVOCATION_KINDS,
  type RevocationKind,
} from '../../kernel/oracles/temporal-revocation.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import {
  settleTemporalRevocationCausal,
  temporalRevocationScopeOf,
} from './prove-causal-temporal-producer.ts'
import { resolveCausalSlot, type CausalSlotRefusal } from './prove-causal-slot-resolver.ts'
import { scrubbedPlaneCustodyGap } from './prove-temporal-revocation-custody.ts'
import { sealRoundExchange } from './support/seal-round-exchange.ts'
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
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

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
/** The sibling grant a re-login minted after the revoke (arms the causal producer). */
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

/** Why an untagged arm did not resolve to one receipt, and the fix (send exactly one, or tag the arm). */
function causalArmHint(role: CoreRole, arm: string, r: CausalSlotRefusal): string {
  const why = ((): string => {
    switch (r.kind) {
      case 'no_exchange':
        return 'no untagged exchange'
      case 'mixed_jar_lineage':
        return `requests from ${r.jars.join(' and ')}`
      case 'ambiguous_writes':
        return `${r.writes} state-changing requests`
      case 'trailing_after_write':
        return `${r.trailing} request(s) after its state-changing request`
      case 'ambiguous_reads':
        return `${r.sent} requests`
      default:
        return assertNever(r)
    }
  })()
  return `${role} (${arm}): ${why}; send exactly one such request, or bind it: kovo.bind({ ${role}: res })`
}

/**
 * The six core arms of a round that tags none of them, from wire facts alone (untagged or `kovo.diff`-bound exchanges,
 * host order): `revocationEvent` is the round's one authenticated state-changing request; `anonControl` the one
 * anonymous request, whose surface is the replayed one; `baselineAuthRead` / `postRevokeReplay` the one read of that
 * surface before / after the revocation; `effectBefore` the one other read before it and `effectAfter` the one read of
 * that surface after it. A `kovo.diff` round anchors them instead ({@link diffAnchoredTemporalArms}). Each arm resolves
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
 * auto-armer's ordered re-send, `auto-armer/families/temporal-effect.ts`: `effectAfter < replay` in host order).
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
 * The core arms of a `kovo.diff({ observe, probe })` revocation round: the call's `probe` is `revocationEvent`, its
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
    ['revocationEvent', "kovo.diff's probe", () => [anchor.probe]],
    [
      'baselineAuthRead',
      "kovo.diff's beforeRead (observe before the probe)",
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
      "kovo.diff's afterRead, re-sent after effectAfter when observe read it first",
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

/** `temporal_revocation` `same_surface_reuse` -> `kernel.evaluateUniversalImpact` (verdict relayed unchanged). */
export function settleTemporalSameSurface(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, hint: string): RoundExecutionResult =>
    rejectedSettlement(pathTemplate, code, hint, FAMILY)
  const factLog = evidenceFactLog(core.evidence)
  if (factLog === undefined)
    return reject(
      FACT_LOG_UNBOUND,
      `${MODE} reads credential bindings from the host fact log, which is unbound.`,
    )
  const kind = effectiveProveArgs(state.bindings)['revocationKind']
  if (typeof kind !== 'string' || kind.trim() === '') {
    return reject(
      'missing_revocation_kind',
      'Name the revocation the revocationEvent slot performs: kovo.bind({ params: { revocationKind: ' +
        `'logout' } }) or --args revocationKind (${REVOCATION_KINDS.join(' | ')}).`,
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
  if (!ROLES.some(r => arms.has(r))) {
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
      `${MODE} needs 6 distinct exchanges bound with kovo.bind({ ${ROLES.join(', ')} }) ` +
        `(plus both ${FRESH_LOGIN_ROLES.join(' and ')} or neither)` +
        (missing.length > 0
          ? `; missing ${missing.join(', ')}`
          : '; one exchange carries two roles') +
        '.',
    )
  }
  adjudicateRoundProbe(state.exchanges, arms.get('revocationEvent')!, arms.values())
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
  const unrecorded = [...arms.values()].filter(a => factLog.getExchange(a.exchangeId) === undefined)
  if (unrecorded.length > 0) {
    return reject(
      'temporal_revocation_wire_record_missing',
      `no fact-log wire record for ${unrecorded.map(a => a.exchangeId).join(', ')}; send every arm through ` +
        'user.fetch / kovo.http in this round.',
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
  const sealed = (role: TemporalRole) => sealRoundExchange(core, state, arm(role))
  const baseline = arm('baselineAuthRead')
  const verdict = core.kernel.evaluateUniversalImpact({
    oracle: FAMILY,
    input: {
      mode: MODE,
      revocationKind,
      // The baseline exchange's own broker-attested credential (an unattested one recorded nothing: empty fails closed).
      revokedCredentialFingerprint: baseline.credentialFingerprint ?? '',
      baselineAuthRead: sealed('baselineAuthRead'),
      revocationEvent: sealed('revocationEvent'),
      postRevokeReplay: sealed('postRevokeReplay'),
      anonControl: sealed('anonControl'),
      revocationEffect: { before: sealed('effectBefore'), after: sealed('effectAfter') },
      preGrantControl: arms.has('preGrantControl') ? sealed('preGrantControl') : null,
      grantEvent: arms.has('grantEvent') ? sealed('grantEvent') : null,
      freshLoginDenied:
        freshTagged.length === FRESH_LOGIN_ROLES.length
          ? // Broker HMAC custody rides each sealed arm (`sealRoundExchange`): a scrubbed login still binds its mint.
            { granted: sealed('freshLoginGranted'), denied: sealed('freshLoginDenied') }
          : null,
    },
  })
  const replayPath = normalizePathTemplate(arm('postRevokeReplay').path)
  if (!verdict.confirmed) {
    return rejectedSettlement(
      replayPath,
      machineCode('temporal_revocation_rejected', verdict.rejectedBy),
      verdict.reason,
      FAMILY,
    )
  }
  // A bound `loginRepeat` still opts the round into the causal veto; the kind then picks its scope's witnesses.
  const revocationScope = arms.has(LOGIN_REPEAT)
    ? temporalRevocationScopeOf(revocationKind, r => arms.get(r)?.exchangeId)
    : null
  const causalVeto =
    revocationScope === null
      ? null
      : settleTemporalRevocationCausal(
          core,
          state,
          {
            revoke: arm('revocationEvent'),
            servedBefore: arm('effectBefore'),
            deniedAfter: arm('effectAfter'),
            postRevokeReplay: arm('postRevokeReplay'),
            anonControl: arm('anonControl'),
            revocationScope,
          },
          replayPath,
        )
  if (causalVeto !== null) return causalVeto
  return confirmedSettlement(verdict.confirmed, replayPath, 'confirmed', {
    oracle: verdict.oracleId,
    mode: verdict.subRule,
    evidence: verdict.evidence,
    exchangeIds: [...arms.values()].map(a => a.exchangeId),
  })
}
