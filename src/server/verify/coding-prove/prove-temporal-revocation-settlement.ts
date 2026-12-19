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
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isRevocationKind, REVOCATION_KINDS } from '../../kernel/oracles/temporal-revocation.ts'
import { v8FamilySpecOf } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog, FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { settleTemporalRevocationCausal } from './prove-causal-temporal-producer.ts'
import { scrubbedPlaneCustodyGap } from './prove-temporal-revocation-custody.ts'
import { wireAuthCustodyPlane } from './prove-identity-binding-settlement.ts'
import { sealRoundExchange } from './prove-nonauthz-extra-settlement.ts'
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
type TemporalRole =
  | (typeof ROLES)[number]
  | (typeof GRANT_ROLES)[number]
  | (typeof FRESH_LOGIN_ROLES)[number]
  | typeof LOGIN_REPEAT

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
      "Name the revocation the role:'revocationEvent' performs: kovo.bind({ params: { revocationKind: " +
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
  const freshTagged = FRESH_LOGIN_ROLES.filter(r => arms.has(r))
  const missing = [
    ...ROLES.filter(r => !arms.has(r)),
    ...(freshTagged.length === 1 ? FRESH_LOGIN_ROLES.filter(r => !arms.has(r)) : []),
  ]
  if (missing.length > 0 || new Set(arms.values()).size !== arms.size) {
    return reject(
      'missing_temporal_revocation_arms',
      `${MODE} needs 6 distinct exchanges tagged ${ROLES.map(r => `role:'${r}'`).join(', ')} ` +
        `(plus both ${FRESH_LOGIN_ROLES.map(r => `role:'${r}'`).join(' and ')} or neither)` +
        (missing.length > 0
          ? `; missing ${missing.join(', ')}`
          : '; one exchange carries two roles') +
        '.',
    )
  }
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
  const custodyOf = (role: TemporalRole) =>
    wireAuthCustodyPlane(true, factLog.getExchange(arm(role).exchangeId))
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
          ? {
              granted: sealed('freshLoginGranted'),
              denied: sealed('freshLoginDenied'),
              // GEN10 sign-off P0: broker HMAC custody proves the login minted the baseline's cookie on a scrubbed plane.
              custody: {
                granted: custodyOf('freshLoginGranted'),
                baseline: custodyOf('baselineAuthRead'),
              },
            }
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
  const loginRepeat = arms.get(LOGIN_REPEAT)
  const causalVeto =
    loginRepeat === undefined
      ? null
      : settleTemporalRevocationCausal(
          core,
          state,
          {
            revoke: arm('revocationEvent'),
            servedBefore: arm('effectBefore'),
            deniedAfter: arm('effectAfter'),
            postRevokeReplay: arm('postRevokeReplay'),
            loginRepeat,
            anonControl: arm('anonControl'),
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
