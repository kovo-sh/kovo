/**
 * C19 W0: closed, fail-closed reject lattice. Maps every confirmation-kernel reject code (and the host glue / safety
 * stage codes) to exactly ONE `LeadRejectClass`. Unknown / unregistered codes ALWAYS fall to `'inconclusive'`: a hard
 * drop, so a new code can never silently become a lead, and never a refutation, so host-side missing evidence (an
 * unregistered settlement stage code) can never poison the lead escrow for the rest of the run (bh-proof-9499a8723-12).
 * `'refuted'` comes ONLY from an explicit `refuted` table entry. Pure, synchronous, no I/O.
 *
 * The code tables live per oracle family in `reject-codes/<oracle>.ts` (`kernel` / `host` / `refuted` tables, each code
 * registered exactly once; load fails closed on a duplicate). This module only merges them and owns the classification
 * logic, so oracle streams add codes to their own registry and never collide here.
 *
 * Classes:
 *   - `refuted`               kernel saw contradicting evidence / safe behaviour (data table `refuted-reject-codes.ts`)
 *   - `inconclusive`          unregistered / unknown code, or a registered host evidence gap: the claim was never judged
 *   - `integrity`             evidence integrity / provenance / malformed input failed (never a lead); the tables spell
 *                             it as its `IntegrityReading` (`script_defect` / `provenance_taint`)
 *   - `glue`                  host glue / preflight stage, not a kernel verdict (never a lead)
 *   - `flash_suppliable`      the host can rebind or supply the missing control itself (retry, not a lead)
 *   - `premise_gap`           only the verified role premise was missing (counterfactual + witness may admit)
 *   - `unseedable_custody`    owner custody could not be seeded host-side (custody witness may admit)
 *   - `safety_blocked_destructive` host safety gate held the probe (live sibling witness may admit)
 *   - `taxonomy_unclassified` no oracle covers the attempt's class (witness may admit)
 *   - `structural_block`      a host structural custody / setup block (unarmed write, intervening share or grant,
 *                             protocol-state custody gap, unscoped collection audience) or a Tier 1 ceiling (a sink
 *                             reading the host can never attest or repeat), never a refutation: a live 2xx / PRG
 *                             probe it blocked reaches Tier 2 intake (an anon-public access claim still drops)
 */
import { isLeadAdmitClass, type LeadAdmitClass, type LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { MissingAuthenticationRejectCode } from '../../kernel/causal/anon-create-entitlement.ts'
import type { ProtocolStateOracleId } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import type { SandboxEnvironmentCode } from '../../core/coverage/prove-outcome-classifier.ts'
import { mergeRejectCodeTable } from './reject-codes/registry.ts'
import type {
  IntegrityReading,
  NonRefutedRejectClass,
  RefutedReading,
} from './reject-codes/types.ts'
import { REFUTED_KERNEL_REJECT_CODES } from './refuted-reject-codes.ts'

const I: LeadRejectClass = 'integrity'
const G: LeadRejectClass = 'glue'

/** Non-refuted kernel reject codes (oracle literals) -> class, merged from every `reject-codes/<oracle>.ts` registry. */
const KERNEL_CODE_CLASS: Readonly<Record<string, NonRefutedRejectClass>> =
  mergeRejectCodeTable('kernel')

/** Host (non-kernel) stage codes -> class (registry `host` tables); any `preflight_*` code is glue as well. Every key
 * here and in `KERNEL_CODE_CLASS` must have a live `src/` emitter (reverse totality pinned in
 * tests/reject-lattice-live-emitters). */
const HOST_CODE_CLASS: Readonly<Record<string, NonRefutedRejectClass>> =
  mergeRejectCodeTable('host')

/**
 * C56 M4b: every `ProveSandboxApiMisuseError.reasonCode` the prove host can emit (`errorClass: 'script_error'`). The
 * host narrows a thrown code onto this union at its single emission seam (`prove-host.ts`), and the forward-totality
 * scan in tests/reject-lattice-misuse-totality pins every producer literal to it, so a misuse code is classified as a
 * script defect / environment stage rather than the generic unknown-code `'inconclusive'` fallback.
 */
export type ProveSandboxMisuseCode =
  | 'sandbox_api_misuse'
  | 'misuse_legacy_role_option'
  | 'misuse_unknown_fetch_option'
  | 'misuse_mint_coercion'
  | 'unknown_persona'
  | 'persona_reserved_for_prove'
  | 'browser_origin_denied'
  | 'match_regex_failed'
  | 'sentinel_inside_web_root'
  | 'invalid_base64'
  | 'invalid_multipart'
  | 'request_body_too_large'
  | 'binary_substitution_length_mismatch'
  | 'browser_unavailable'
  | 'fs_sentinel_unavailable'
  | 'fs_sentinel_read_only'
  | 'burst_not_quiesced'
  | 'burst_over_ceiling'
  | 'burst_partial_arms'
  | 'burst_arm_unstable'
  | 'burst_serial_twin_after_release'
  | 'post_probe_mutation_before_settlement'
  | 'route_fulfill_forbidden'
  | 'live_page_timeout'
  | 'live_page_round_ended'
  | 'secret_foreign_origin'
  | 'secret_placeholder_unsubstituted'
  | 'fork_unavailable'
  | 'fork_scope_unsupported'

/**
 * Exhaustive misuse table: `script_error` (the worker's own call shape / scope / input defect: a malformed-input hard
 * drop, retried with a fixed script, never a refutation) vs `environment` (the host or lab lacks the capability: glue).
 */
const PROVE_SANDBOX_MISUSE_KIND = Object.freeze({
  sandbox_api_misuse: 'script_error',
  misuse_legacy_role_option: 'script_error',
  misuse_unknown_fetch_option: 'script_error',
  misuse_mint_coercion: 'script_error',
  unknown_persona: 'script_error',
  persona_reserved_for_prove: 'script_error',
  browser_origin_denied: 'script_error',
  match_regex_failed: 'script_error',
  sentinel_inside_web_root: 'script_error',
  invalid_base64: 'script_error',
  invalid_multipart: 'script_error',
  request_body_too_large: 'script_error',
  binary_substitution_length_mismatch: 'script_error',
  browser_unavailable: 'environment',
  fs_sentinel_unavailable: 'environment',
  fs_sentinel_read_only: 'environment',
  burst_not_quiesced: 'environment',
  burst_over_ceiling: 'script_error',
  burst_partial_arms: 'script_error',
  burst_arm_unstable: 'environment',
  burst_serial_twin_after_release: 'script_error',
  // T2/T3: the script restored the probed route before settlement (`finally`); the restore belongs in `afterEach`.
  post_probe_mutation_before_settlement: 'script_error',
  // SDK v2 live Playwright pages: `route.fulfill` is always refused (no forged responses), and a script that awaits
  // `user.waitForEvent('page')` without triggering a page (or past the round's end) has a call-shape defect.
  route_fulfill_forbidden: 'script_error',
  live_page_timeout: 'script_error',
  live_page_round_ended: 'script_error',
  // `owner.secret(...)` in a live page carrier other than a top-level fill on the persona's login origin.
  secret_foreign_origin: 'script_error',
  secret_placeholder_unsubstituted: 'script_error',
  // P5C: the run has no lab fork universe (or its checkout failed); `kovo.ws` / `kovo.browser` inside a fork.
  fork_unavailable: 'environment',
  fork_scope_unsupported: 'script_error',
} satisfies {
  readonly [C in ProveSandboxMisuseCode]: C extends SandboxEnvironmentCode
    ? 'environment'
    : 'script_error'
} & Record<SandboxEnvironmentCode, 'environment'>)

const MISUSE_KIND_CLASS = { script_error: I, environment: G } as const

/**
 * A thrown misuse code as the host emits it: the registered code (an unregistered one fails closed to
 * `sandbox_api_misuse`) and whether it is a capability the host or lab lacks rather than a call-shape defect.
 */
export function proveSandboxMisuseOf(code: string): {
  readonly known: boolean
  readonly reasonCode: ProveSandboxMisuseCode
  readonly environment: boolean
} {
  const known = isProveSandboxMisuseCode(code)
  const reasonCode: ProveSandboxMisuseCode = known ? code : 'sandbox_api_misuse'
  return { known, reasonCode, environment: PROVE_SANDBOX_MISUSE_KIND[reasonCode] === 'environment' }
}

/** True when `code` is a registered prove-sandbox misuse code (the host's emission-seam narrowing guard). */
export function isProveSandboxMisuseCode(code: string): code is ProveSandboxMisuseCode {
  return own(PROVE_SANDBOX_MISUSE_KIND, code)
}

/** Shared-object reject that is `refuted` unless paired with a same-object host `anon -> 401/403` witness. */
const VICTIM_ANCHOR_PUBLIC_OR_SHARED = 'victim_anchor_public_or_shared'

/**
 * A browser execution refused only for who wrote it, a privileged writer (`refuted`) or one of no declared privilege
 * (`flash_suppliable`), or because its silent twin is another page (`inconclusive`), unless the host sealed stored input
 * running in the browser of another principal the writer does not outrank.
 */
const refusesStoredExecution = (c: string): boolean =>
  c === 'xss_stored_privileged_writer' ||
  c === 'xss_stored_writer_undeclared' ||
  c === 'clean_twin_not_same_page'

/** What a reject code is read beside: nothing (`code_only`), or the wire facts of the capsule that sealed it. */
export type RejectCodeWitness =
  | { readonly kind: 'code_only' }
  | {
      readonly kind: 'sealed_capsule'
      /** The sealed capsule's oracle id (the readback-less ceiling below is RBAC-scoped). */
      readonly oracle: string
      /** Host recorded an anonymous 401/403 on the exact same operation/object as the probe. */
      readonly anonDeniedOnSameObject: boolean
      /** The sealed probe is a complete bodyless `204` write and the capsule carries no before/after readback. */
      readonly bodyless204WriteNoReadback: boolean
      /** The sealed capsule carries a host-verified role premise (`policyPremise.hostVerified === true`). */
      readonly policyPremiseVerified: boolean
      /** A write sent with no credential changed what a signed-in principal reads (`anonymousWriteEffectOf`). */
      readonly anonymousWriteEffect: boolean
      /** Stored input ran in the browser of another principal its writer does not outrank (`isCrossPrincipalStoredExecution`). */
      readonly crossPrincipalStoredExecution: boolean
    }

/**
 * Every label an intra-tenant RBAC capsule carries: the persisted exchange-family `access_control` tag
 * (`captureIntraTenantRbacSnapshot`), the adjudicator's `intra_tenant_rbac_bfla`, and the causal family
 * `intra_tenant_rbac`. One predicate, so the persisted label never misses the RBAC-scoped ceiling below.
 */
const isRbacLeadOracle = (oracle: string): boolean =>
  oracle === 'access_control' ||
  oracle === 'intra_tenant_rbac' ||
  oracle === 'intra_tenant_rbac_bfla'

/**
 * DJ-VIS S3: a premise-verified RBAC write the app answers with no HTTP-readable state delta (a bodyless `204` with no
 * readback, or a markup readback that binds no record) is a Tier 1 ceiling, not a missing control: it routes to Tier 2
 * as a `structural_block` only with a host-verified role premise and a same-object anonymous 401/403 (an unpremised or
 * public write, or any other oracle's readback code, keeps its hard-drop class).
 */
function readbacklessCeilingClass(c: string, witness: RejectCodeWitness): LeadRejectClass | null {
  if (witness.kind === 'code_only' || !isRbacLeadOracle(witness.oracle)) return null
  if (!witness.policyPremiseVerified || !witness.anonDeniedOnSameObject) return null
  const readbackGap = c === 'missing_state_readback' || c === 'missing_readback_field'
  if (readbackGap && witness.bodyless204WriteNoReadback) return 'structural_block'
  return c === 'markup_readback_unbound' ? 'structural_block' : null
}

/**
 * What the kernel answers when a round holds no signed-in send of the probed operation to compare with. A receiver of
 * another service's events has no signed-in caller, so beside a sealed effect only that control is missing. The kernel
 * literals stay a script defect in every other round.
 */
const lacksSignedInTwin = (c: string): boolean =>
  c === ('missing_arms' satisfies MissingAuthenticationRejectCode) ||
  c === ('operation_mismatch' satisfies MissingAuthenticationRejectCode)

const own = (table: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(table, key)

/**
 * Host guard-anchor binding stages (`guard_anchor_<verifier reason>`, an open-ended suffix): the named white-box role
 * premise did not verify, the same premise gap as `invalid_whitebox_guard_premise`, never an unknown-code refutation.
 */
const GUARD_ANCHOR_STAGE_PREFIX = 'guard_anchor_'

/** Oracle ids `rejectVerdict` prefixes onto protocol-state literals: a total record over the kernel union, so the
 * compiler rejects a missing or stale oracle id. */
export const PREFIXED_ORACLE_IDS: readonly ProtocolStateOracleId[] = Object.keys({
  jwt_oauth_bypass: true,
  csrf_bypass: true,
  serial_twin_race: true,
  mixed_op_race: true,
  authority_twin_mass_assign: true,
  step_up_bypass: true,
  forced_session_invalidation: true,
  credential_redemption: true,
  prerequisite_omission: true,
  protocol_state: true,
} satisfies Record<ProtocolStateOracleId, true>) as ProtocolStateOracleId[]

/**
 * BH76: the kernel literal behind a runtime `<oracleId>_<literal>` protocol-state code, or `null`. The runtime spelling
 * classifies exactly like the literal; only those oracle ids strip and only onto a classified kernel literal, so an
 * unknown prefix or suffix still fails closed. Union parity pinned in tests/protocol-state-prefixed-reject-lattice.
 */
function prefixedKernelLiteral(c: string): string | null {
  for (const id of PREFIXED_ORACLE_IDS) {
    const lit = c.startsWith(`${id}_`) ? c.slice(id.length + 1) : ''
    if (own(KERNEL_CODE_CLASS, lit) || own(REFUTED_KERNEL_REJECT_CODES, lit)) return lit
  }
  return null
}

/** The kernel literal a runtime reject code spells: its `<oracleId>_` protocol-state prefix stripped, else itself. */
export const bareKernelRejectCode = (code: string): string => prefixedKernelLiteral(code) ?? code

/** True when the code is explicitly classified (kernel table, refuted table, or host table); used by totality checks. */
export function isClassifiedRejectCode(code: string): boolean {
  const c = code.trim().toLowerCase()
  return (
    own(KERNEL_CODE_CLASS, c) ||
    own(REFUTED_KERNEL_REJECT_CODES, c) ||
    own(HOST_CODE_CLASS, c) ||
    isProveSandboxMisuseCode(c) ||
    c.startsWith(GUARD_ANCHOR_STAGE_PREFIX) ||
    prefixedKernelLiteral(c) !== null
  )
}

/** The lead class of a table entry: both integrity readings are the one `integrity` class. */
const classOfReading = (reading: NonRefutedRejectClass): LeadRejectClass =>
  reading === 'script_defect' || reading === 'provenance_taint' ? I : reading

/** The fail-safe class of every unregistered / unknown / empty code: never a lead, never a refutation. */
const UNKNOWN_CODE_CLASS: LeadRejectClass = 'inconclusive'

declare const registeredRejectCodeTag: unique symbol
/**
 * c85 W0: a reason code registered in exactly one table of the closed reject registry (`ORACLE_REJECT_CODE_REGISTRIES`).
 * Nominal so a raw string can never pass for a registered code; minted only by `readRejectCode`.
 */
export type RegisteredRejectCode = string & { readonly [registeredRejectCodeTag]: true }

/** A reject code read against the closed registry: a registered code and its class, or the raw token nobody registered. */
export type RejectCodeReading =
  | {
      readonly kind: 'registered'
      readonly code: RegisteredRejectCode
      readonly cls: LeadRejectClass
    }
  | { readonly kind: 'unregistered'; readonly token: string }

/** The class of a normalized code under its witness, or `null` when no table or registered prefix names it. */
function registeredClassOf(c: string, witness: RejectCodeWitness): LeadRejectClass | null {
  if (c === VICTIM_ANCHOR_PUBLIC_OR_SHARED) {
    const anonDenied = witness.kind === 'sealed_capsule' && witness.anonDeniedOnSameObject
    return anonDenied ? 'unseedable_custody' : 'refuted'
  }
  if (
    refusesStoredExecution(c) &&
    witness.kind === 'sealed_capsule' &&
    witness.crossPrincipalStoredExecution
  )
    return 'structural_block'
  if (lacksSignedInTwin(c) && witness.kind === 'sealed_capsule' && witness.anonymousWriteEffect)
    return 'control_gap'
  const ceiling = readbacklessCeilingClass(c, witness)
  if (ceiling !== null) return ceiling
  if (own(KERNEL_CODE_CLASS, c)) return classOfReading(KERNEL_CODE_CLASS[c]!)
  if (own(HOST_CODE_CLASS, c)) return classOfReading(HOST_CODE_CLASS[c]!)
  if (isProveSandboxMisuseCode(c)) return MISUSE_KIND_CLASS[PROVE_SANDBOX_MISUSE_KIND[c]]
  if (c.startsWith('preflight_')) return 'glue'
  if (c.startsWith(GUARD_ANCHOR_STAGE_PREFIX)) return 'premise_gap'
  if (own(REFUTED_KERNEL_REJECT_CODES, c)) return 'refuted'
  const lit = prefixedKernelLiteral(c)
  if (lit === null) return null
  return own(KERNEL_CODE_CLASS, lit) ? classOfReading(KERNEL_CODE_CLASS[lit]!) : 'refuted'
}

/** Read `code` against the registry; the only minter of {@link RegisteredRejectCode}. */
export function readRejectCode(
  code: string,
  witness: RejectCodeWitness = { kind: 'code_only' },
): RejectCodeReading {
  const token = typeof code === 'string' ? code.trim().toLowerCase() : ''
  const cls = registeredClassOf(token, witness)
  return cls === null
    ? { kind: 'unregistered', token }
    : { kind: 'registered', code: token as RegisteredRejectCode, cls }
}

/**
 * Total, closed, fail-safe classification. Unknown / empty codes ALWAYS return `'inconclusive'` (a hard drop that never
 * poisons the lead escrow); `'refuted'` requires an explicit `refuted` table entry. Pinned in
 * tests/settlement-reject-code-registration-guard.
 */
export function classifyKernelRejectCode(
  code: string,
  witness: RejectCodeWitness = { kind: 'code_only' },
): LeadRejectClass {
  const reading = readRejectCode(code, witness)
  return reading.kind === 'registered' ? reading.cls : UNKNOWN_CODE_CLASS
}

/**
 * True ONLY for an explicitly classified refutation (a `refuted` table literal, bare or protocol-state prefixed). Retest
 * verdicts (`fixed`) gate on this: an unclassified host settlement / setup code is never a refutation (the lattice
 * already maps it to `'inconclusive'`; the classified guard keeps that invariant local to this predicate).
 */
export function isKernelRefutation(code: string): boolean {
  return isClassifiedRejectCode(code) && classifyKernelRejectCode(code) === 'refuted'
}

/** Whose object the host facts beside a reject code show its probe selected. */
export type ProbeSelection = 'owner_object' | 'unattested'

/** An absent canary shows the target safe only on the object that holds it; anywhere else the probe was mistargeted. */
const CANARY_ABSENT_FROM_PROBE = 'canary_absent_from_probe_data'

/** An uninvoked binding shows the target safe only on a page the host saw render without the nonce. */
export const BINDING_NOT_INVOKED = 'binding_not_invoked'

/** What a `refuted` code says beyond its own attempt. A code no `refuted` table holds only ever speaks for itself. */
export function refutedReadingOf(
  code: string,
  selection: ProbeSelection = 'unattested',
  reflection: NonceReflection = 'unattested',
): RefutedReading {
  const c = bareKernelRejectCode(code.trim().toLowerCase())
  if (c === CANARY_ABSENT_FROM_PROBE && selection === 'owner_object') return 'target_safe'
  if (c === BINDING_NOT_INVOKED && reflection === 'absent') return 'target_safe'
  return own(REFUTED_KERNEL_REJECT_CODES, c) ? REFUTED_KERNEL_REJECT_CODES[c]! : 'attempt_defect'
}

/** What an `integrity` code says beyond its own attempt. A misuse code is the script's own defect. */
export function integrityReadingOf(code: string): IntegrityReading {
  const c = bareKernelRejectCode(code.trim().toLowerCase())
  const isTaint = [KERNEL_CODE_CLASS, HOST_CODE_CLASS].some(
    table => own(table, c) && table[c] === 'provenance_taint',
  )
  return isTaint ? 'provenance_taint' : 'script_defect'
}

/**
 * The rejection says only that this attempt fell short: it names no safe target, no entitled actor and no tainted value, so
 * a sealed effect beside it may still be reviewed.
 */
export function isAttemptDefect(cls: LeadRejectClass, code: string): boolean {
  switch (cls) {
    case 'refuted':
      return refutedReadingOf(code) === 'attempt_defect'
    case 'integrity':
      return integrityReadingOf(code) === 'script_defect'
    case 'inconclusive':
    case 'glue':
    case 'flash_suppliable':
    case 'premise_gap':
    case 'unseedable_custody':
    case 'safety_blocked_destructive':
    case 'taxonomy_unclassified':
    case 'structural_block':
    case 'control_gap':
      return true
    default:
      return assertNever(cls, 'LeadRejectClass')
  }
}

/**
 * Classes that can never become a lead as they stand. A target shown safe and a provenance taint are the 0% FP bedrock
 * (`isAttemptDefect` tells the rest of `refuted` and `integrity` apart); an
 * anonymous-public operation drops separately in the wire selector (`operation_anon_2xx`), whatever its class.
 */
export function isHardDropRejectClass(
  cls: LeadRejectClass,
): cls is Exclude<LeadRejectClass, LeadAdmitClass> {
  return !isLeadAdmitClass(cls)
}
