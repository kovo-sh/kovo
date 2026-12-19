/**
 * PROOF-GT-ACCEL-2 K2: the `xff_ratelimit_bypass` prove route (`layer: verify`, host-only). A finished round's
 * role-tagged arms (`baseline` x>=3 -> `spoofed` -> `spoofedFollowUp` + `postSpoofControl`, one operation, one
 * persona) are rebuilt from their host-recorded HostFactLog facts and handed to the untouched kernel oracle through
 * the terminal registry's `modern_saas` pointer, which re-binds every cited field to digest-verified custody. The host
 * adds only what custody alone cannot carry: the broker-observed egress socket address and the wire credential
 * identity. An arm the host cannot attest is a typed reject; the kernel is the only verdict source.
 */
import { createHash } from 'node:crypto'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { oracleModeContractsOf, roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { contractRoleSlotGap } from './prove-role-arity.ts'

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
export const XFF_RATELIMIT_ORACLE = 'xff_ratelimit_bypass'
const STAGE = XFF_RATELIMIT_ORACLE
const SINGLE_ROLES = ['spoofed', 'spoofedFollowUp', 'postSpoofControl'] as const
/** The settlement's own `baseline` arity (the kernel's under-limit baseline run). */
const MIN_BASELINE_ARMS = 3
/** Credential identity of a wire the broker attested carried no credential (every arm of an anonymous round). */
const NO_CREDENTIAL_WIRE = createHash('sha256')
  .update('kovo:no-credential-wire', 'utf8')
  .digest('hex')

type HostFactLog = Extract<ProveHostCore['evidence'], { kind: 'recorded' }>['factLog']
type ArmBinding =
  | { readonly kind: 'bound'; readonly exchange: XffRateLimitExchange }
  | { readonly kind: 'unattested'; readonly why: string }

/** Domain tag of an anonymous cookie-bearing wire identity (distinct from {@link NO_CREDENTIAL_WIRE}). */
const ANON_COOKIE_WIRE_DOMAIN = 'kovo:anon-cookie-wire'

/**
 * Credential identity of an arm with no principal fingerprint, read from the broker's projected wire-auth custody of its
 * own fact. A projected wire carrying no credential atom (no principal header, `Cookie` pair or custody-valued query
 * parameter) is the attested credential-free wire. A projected anonymous wire whose only atoms are cookies (an app's
 * anonymous session or rate-limit cookie) is identified by `sha256(sorted (carrier, name, valueHmac))` over its own
 * run-keyed atom HMACs: the same jar on every arm seals one identity regardless of atom order, a rotated or dropped
 * cookie seals another (the kernel's same-credential check then fails closed). Unprojected custody, a persona-vault
 * binding, a header or query atom, or broker provenance claiming an authenticated wire stays `null` (unattested); a
 * credential is never synthesized.
 */
function anonymousWireIdentityOf(
  fact: Pick<HostExchangeFact, 'wireAuthCustody' | 'wireCredentialProvenance'>,
): string | null {
  const custody = fact.wireAuthCustody
  if (custody === undefined || fact.wireCredentialProvenance?.authenticated === true) return null
  if (custody.hostPersonaBinding.kind !== 'unbound') return null
  const atoms = custody.wireCredentialAtoms
  if (atoms.length === 0) return NO_CREDENTIAL_WIRE
  if (atoms.some(a => a.carrier !== 'cookie')) return null
  const tuples = atoms
    .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  return createHash('sha256')
    .update(`${ANON_COOKIE_WIRE_DOMAIN}\n${tuples.join('\n')}`, 'utf8')
    .digest('hex')
}

/** One recorded arm -> kernel exchange: every field read from its fact, plus the broker-attested egress + credential. */
function bindArm(factLog: HostFactLog, arm: RecordedProveExchange): ArmBinding {
  const fact = factLog.getExchange(arm.exchangeId)
  if (!fact) return { kind: 'unattested', why: `${arm.exchangeId} is not in the host fact log` }
  if (arm.egressIp === undefined)
    return {
      kind: 'unattested',
      why: `${arm.exchangeId} carries no broker-observed egress address`,
    }
  // Kernel custody re-reads `ts` from `fact.timestampMs` verbatim; any other claim (a span, or NaN -> canonJson 'null')
  // fails `host_fact_log_field_mismatch`, so an unstamped fact is unattested rather than guessed.
  const ts = fact.timestampMs
  if (ts === undefined || !Number.isFinite(ts))
    return {
      kind: 'unattested',
      why: `${arm.exchangeId} carries no host clock stamp (timestampMs)`,
    }
  const credentialFingerprint = arm.credentialFingerprint ?? anonymousWireIdentityOf(fact)
  if (credentialFingerprint === null)
    return {
      kind: 'unattested',
      why: `${arm.exchangeId} carries no attested wire credential identity`,
    }
  return {
    kind: 'bound',
    exchange: {
      hostWitness: createHostVerifiedExchangeWitness(
        arm.exchangeId,
        'broker_transcript',
        computeHostExchangeContentDigest(fact),
      ),
      signedExchangeId: arm.exchangeId,
      origin: fact.origin,
      method: fact.method,
      path: fact.pathAndQuery,
      status: fact.status,
      ts,
      ...(fact.startedAt !== undefined ? { startedAt: fact.startedAt } : {}),
      ...(fact.endedAt !== undefined ? { endedAt: fact.endedAt } : {}),
      actor: fact.actor ?? 'anon',
      credentialFingerprint,
      requestBodyHash: createHash('sha256')
        .update(fact.rawRequestBody ?? '', 'utf8')
        .digest('hex'),
      egressIp: arm.egressIp,
      requestHeaders: { ...fact.requestHeaders },
      responseHeaders: { ...fact.responseHeaders },
    },
  }
}

/** `xff_ratelimit_bypass` -> terminal `modern_saas` pointer -> kernel `evaluateXffRateLimitBypass`, relayed verbatim. */
export function settleXffRateLimitRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, hint: string) => rejectedSettlement(pathTemplate, code, hint, STAGE)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return reject(
        FACT_LOG_UNBOUND,
        `${STAGE} needs a bound host fact log (${core.evidence.reason}).`,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const modes = oracleModeContractsOf(XFF_RATELIMIT_ORACLE, input.mode)
  const armsOf = (role: string): RecordedProveExchange[] => {
    const tags = new Set(roleTagsWithSynonyms(modes, role))
    return state.exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  }
  const slotGap = () =>
    contractRoleSlotGap(core.personaMap.keys(), state.exchanges, modes, {
      baseline: MIN_BASELINE_ARMS,
    })
  const baselineArms = armsOf('baseline')
  if (baselineArms.length < MIN_BASELINE_ARMS)
    return withRejectFacts(
      reject(
        'missing_witness_role',
        `Send >= ${MIN_BASELINE_ARMS} baseline arms, each kovo.bind({ baseline: res }) (got ${baselineArms.length}).`,
      ),
      slotGap(),
    )
  const singles: RecordedProveExchange[] = []
  for (const role of SINGLE_ROLES) {
    const arms = armsOf(role)
    if (arms.length !== 1)
      return withRejectFacts(
        reject(
          'missing_witness_role',
          `Send exactly ONE kovo.bind({ ${role}: res }) arm (got ${arms.length}).`,
        ),
        slotGap(),
      )
    singles.push(arms[0]!)
  }
  const bound: XffRateLimitExchange[] = []
  for (const arm of [...baselineArms, ...singles]) {
    const b = recordedIds.has(arm.exchangeId)
      ? bindArm(factLog, arm)
      : ({ kind: 'unattested', why: `${arm.exchangeId} was not recorded this round` } as const)
    if (b.kind === 'unattested') return reject('xff_arm_unattested', `Host custody: ${b.why}.`)
    bound.push(b.exchange)
  }
  const [spoofed, spoofedFollowUp, postSpoofControl] = bound.slice(baselineArms.length)
  const kernelInput: XffRateLimitBypassInput = {
    baseline: bound.slice(0, baselineArms.length),
    spoofed: spoofed!,
    spoofedFollowUp: spoofedFollowUp!,
    postSpoofControl: postSpoofControl!,
  }
  const res = core.kernel.evaluateTerminalOracle(
    factLog,
    { kind: 'modern_saas', oracle: XFF_RATELIMIT_ORACLE, input: kernelInput },
    { runId: core.runId },
  )
  const probePath = normalizePathTemplate(singles[0]!.path)
  if (!res.confirmed)
    return rejectedSettlement(
      probePath,
      machineCode('xff_ratelimit_bypass_rejected', res.modernSaasVerdict?.rejectedBy),
      res.reason,
      STAGE,
    )
  return confirmedSettlement(res.confirmed, probePath, 'confirmed', {
    oracle: XFF_RATELIMIT_ORACLE,
    mode: input.mode ?? null,
    vulnClass: XFF_RATELIMIT_ORACLE,
    evidence: res.evidence ?? {},
    exchangeIds: [...baselineArms, ...singles].map(e => e.exchangeId),
  })
}
