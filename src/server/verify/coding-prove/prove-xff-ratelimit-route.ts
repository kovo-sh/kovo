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
import { arityRoleSlotGap, roleSlotGapReject, type RoleArity } from './prove-role-arity.ts'

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
export const XFF_RATELIMIT_ORACLE = 'xff_ratelimit_bypass'
const STAGE = XFF_RATELIMIT_ORACLE
const SINGLE_ROLES = ['spoofed', 'spoofedFollowUp', 'postSpoofControl'] as const
/** The settlement's own `baseline` arity (the kernel's under-limit baseline run). */
const MIN_BASELINE_ARMS = 3
const ROLE_ARITY = {
  baseline: { min: MIN_BASELINE_ARMS, max: Infinity },
  spoofed: { min: 1, max: 1 },
  spoofedFollowUp: { min: 1, max: 1 },
  postSpoofControl: { min: 1, max: 1 },
} as const satisfies Record<'baseline' | (typeof SINGLE_ROLES)[number], RoleArity>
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
  const egressIp = fact.egressIp ?? arm.egressIp
  if (egressIp === undefined)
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
      egressIp,
      requestHeaders: { ...fact.requestHeaders },
      responseHeaders: { ...fact.responseHeaders },
    },
  }
}

/** One bound arm of the round, under the role name the kernel's reasons use. */
interface NamedArm {
  readonly role: string
  readonly exchange: XffRateLimitExchange
}

/** An arm's wire cookies as the broker recorded them: name -> run-keyed value HMACs (never a value). */
function wireCookiesOf(factLog: HostFactLog, arm: NamedArm): ReadonlyMap<string, string> {
  const cookies = new Map<string, string>()
  const custody = factLog.getExchange(arm.exchange.hostWitness.signedExchangeId)?.wireAuthCustody
  const atoms = (custody?.wireCredentialAtoms ?? []).filter(a => a.carrier === 'cookie')
  for (const { name, valueHmac } of atoms.toSorted((a, b) => (a.valueHmac < b.valueHmac ? -1 : 1)))
    cookies.set(name, `${cookies.get(name) ?? ''}${valueHmac},`)
  return cookies
}

const nameList = (names: Iterable<string>): string => [...names].sort().join(', ') || 'none'

/** Which arm's credential left `baseline[0]`'s, and by which cookies. Names, HMAC equality and hash prefixes only. */
function credentialDiffHint(factLog: HostFactLog, arms: readonly NamedArm[]): string {
  const base = arms[0]!
  const fingerprintOf = (a: NamedArm) => a.exchange.credentialFingerprint
  const diverged = arms.find(a => fingerprintOf(a) !== fingerprintOf(base))
  if (diverged === undefined) return ''
  const [was, now] = [wireCookiesOf(factLog, base), wireCookiesOf(factLog, diverged)]
  const changed = [...was.keys()].filter(n => now.has(n) && now.get(n) !== was.get(n))
  const added = [...now.keys()].filter(n => !was.has(n))
  const dropped = [...was.keys()].filter(n => !now.has(n))
  const shown = arms.filter(
    a => a === base || a === diverged || a.role === 'spoofed' || a.role === 'postSpoofControl',
  )
  const summaries = shown.map(
    a =>
      `${a.role} {actor ${a.exchange.actor}, credentialFingerprint ${fingerprintOf(a).slice(0, 12)}, ` +
      `cookies ${nameList(wireCookiesOf(factLog, a).keys())}}`,
  )
  return (
    ` ${base.role} vs ${diverged.role}: cookies changed: ${nameList(changed)}; added: ${nameList(added)}; ` +
    `dropped: ${nameList(dropped)}. ${summaries.join('; ')}.`
  )
}

const isRateLimitHeader = (name: string): boolean =>
  name === 'retry-after' || name.startsWith('ratelimit') || name.startsWith('x-ratelimit')

/** An answer's `Retry-After`, `RateLimit*` and `X-RateLimit*` headers, verbatim (`''`: it carried none). */
const rateLimitHeadersOf = (exchange: XffRateLimitExchange): string =>
  Object.entries(exchange.responseHeaders ?? {})
    .filter(([name]) => isRateLimitHeader(name.toLowerCase()))
    .map(([name, value]) => `${name.toLowerCase()}: ${JSON.stringify(value)}`)
    .join(', ')

/**
 * Where the baseline run stopped being "one passing status, then only 429s". The kernel enters its throttle check only
 * after some baseline arm answered 429, so a first 429 always exists here.
 */
function brokenBurstOf(baseline: readonly XffRateLimitExchange[]): string {
  const first = baseline.findIndex(e => e.status === 429)
  if (first === 0)
    return 'baseline[0] already answered 429, so no request passed before the throttle'
  const resumed = baseline.findIndex((e, i) => i > first && e.status !== 429)
  const passing = baseline[0]!.status
  const passedEvenly =
    passing !== null &&
    passing >= 200 &&
    passing < 400 &&
    baseline.slice(0, first).every(e => e.status === passing)
  return passedEvenly && resumed !== -1
    ? `baseline[${first}] answered 429 but baseline[${resumed}] answered ${baseline[resumed]!.status}, so the throttle did not hold`
    : `the answers before the first 429 (baseline[${first}]) are not one repeated 2xx or 3xx status`
}

/** The baseline run as the host saw it: request count, sender, statuses, timing and rate-limit headers. */
function baselineBurstHint(arms: readonly NamedArm[]): string {
  const baseline = arms.slice(0, -SINGLE_ROLES.length)
  const { egressIp, actor, ts: startTs } = baseline[0]!.exchange
  const counts = new Map<string, number>()
  for (const { exchange } of baseline) {
    const status = String(exchange.status)
    counts.set(status, (counts.get(status) ?? 0) + 1)
  }
  const answers = baseline.map(({ role, exchange }) => {
    const headers = rateLimitHeadersOf(exchange)
    return `${role} +${exchange.ts - startTs}ms ${exchange.status}${headers && ` {${headers}}`}`
  })
  const noHeaders = baseline.every(a => rateLimitHeadersOf(a.exchange) === '')
  return (
    ` Host-observed: ${baseline.length} baseline requests from egress IP ${egressIp} as actor ${actor} with one credential; ` +
    `statuses: ${[...counts].map(([status, n]) => `${status} x${n}`).join(', ')}. ${answers.join('; ')}. ` +
    (noHeaders
      ? 'No baseline answer carried a Retry-After, RateLimit-* or X-RateLimit-* header. '
      : '') +
    `No throttle boundary yet: ${brokenBurstOf(baseline.map(a => a.exchange))}. ` +
    'The baseline must pass with one repeated status, then answer 429 at least twice in a row, before spoofed.'
  )
}

/** What the host adds to a kernel rejection it can explain from its own facts (`''`: nothing). */
function rejectionDetailOf(
  factLog: HostFactLog,
  rejectedBy: string | null | undefined,
  arms: readonly NamedArm[],
): string {
  if (rejectedBy?.endsWith('credential_fingerprint_mismatch') === true)
    return credentialDiffHint(factLog, arms)
  if (rejectedBy === 'xff_throttle_baseline_not_burst') return baselineBurstHint(arms)
  const baseMethod = arms[0]!.exchange.method
  const spoofedMethod = arms.find(a => a.role === 'spoofed')!.exchange.method
  return rejectedBy === 'xff_target_mismatch' && baseMethod !== spoofedMethod
    ? ` baseline[0] is a ${baseMethod} but spoofed is a ${spoofedMethod}: send a cookie or CSRF bootstrap ${baseMethod} ` +
        "untagged (or inside kovo.setup) before the first kovo.control('baseline', ...)."
    : ''
}

/** `xff_ratelimit_bypass` -> terminal `modern_saas` pointer -> kernel `evaluateXffRateLimitBypass`, relayed verbatim. */
export function settleXffRateLimitRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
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
  const slotGap = arityRoleSlotGap(core.personaMap.keys(), state.exchanges, modes, ROLE_ARITY)
  if (slotGap !== null) {
    const { code, hint } = roleSlotGapReject(slotGap)
    const arity = `Every role takes one arm; baseline takes >= ${MIN_BASELINE_ARMS}.`
    return withRejectFacts(reject(code, `${hint} ${arity}`), slotGap)
  }
  const baselineArms = armsOf('baseline')
  const singles = SINGLE_ROLES.flatMap(armsOf)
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
  core.onCounter?.('coding_prove.modern_saas.direct_custody_settled')
  const probePath = normalizePathTemplate(singles[0]!.path)
  if (!res.confirmed) {
    const rejectedBy = res.modernSaasVerdict?.rejectedBy
    const arms = bound.map((exchange, i): NamedArm => ({
      role: SINGLE_ROLES[i - baselineArms.length] ?? `baseline[${i}]`,
      exchange,
    }))
    return rejectedSettlement(
      probePath,
      machineCode('xff_ratelimit_bypass_rejected', rejectedBy),
      `${res.reason}${rejectionDetailOf(factLog, rejectedBy, arms)}`,
      STAGE,
    )
  }
  return confirmedSettlement(res, probePath, 'confirmed', {
    oracle: XFF_RATELIMIT_ORACLE,
    mode: input.mode ?? null,
    vulnClass: XFF_RATELIMIT_ORACLE,
    evidence: res.evidence ?? {},
    decidingExchangeId: singles[0]!.exchangeId,
    exchangeIds: [...baselineArms, ...singles].map(e => e.exchangeId),
  })
}
