/**
 * Inline review pins of a parity-corpus case, settled on the evaluators that outlive the legacy single-hop receipt
 * (`tests/kernel-parity-pin.test.ts`, LKD W0f). Auto-discovered, never a case list: a {@link SETTLERS} row names one
 * inline pin field (plus the oracle its entries name) and the surviving evaluator that judges it, with the input
 * translation the field's own suite uses.
 *
 * A case takes this route only when its pins still discriminate there:
 *  - every FP variant rejects with a named code (a confirming one fails the case, it never falls back);
 *  - at least one recorded TP twin confirms on the same evaluator;
 *  - no FP variant rejects with a code that also rejects one of the case's own TP twins (that code says nothing);
 *  - an FP variant whose recorded code is a live one rejects with exactly that code.
 * A case that fails one of the last three keeps its receipt replay; its pinned signature still catches a later move.
 * Where the recorded code names a deleted oracle (`codes: 'retired_oracle'`), the signature alone pins the code.
 * Signature: `surviving_evaluator/<evaluator>:<sorted FP codes joined by '+'>`, evaluators joined by `,`.
 */
import assert from 'node:assert/strict'
import { loadBmcFamilies } from '../../scripts/lib/clean-twin-bmc-registry.mts'
import type { BoundedTrace } from '../../scripts/lib/clean-twin-bmc.mts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../../src/server/core/http/auth-custody-facts.ts'
import { evaluateWireRbac } from '../../src/server/kernel/authz/wire-rbac-core.ts'
import {
  buildEvidenceFactGraph,
  createKernel,
  evaluateCrossAccountEnrollmentOracle,
  type CrossAccountEnrollmentInput,
} from '../../src/server/kernel/index.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseParityInput,
} from '../../src/server/kernel/oracles/anti-abuse-parity.ts'
import { evaluateAppStatedLimits } from '../../src/server/kernel/oracles/app-stated-limits.ts'
import { evaluateAuthStateMachineOracle } from '../../src/server/kernel/oracles/auth-state-machine.ts'
import { evaluateBrowserClickjacking } from '../../src/server/kernel/oracles/browser-clickjacking.ts'
import { evaluateBrowserCsrf } from '../../src/server/kernel/oracles/browser-csrf.ts'
import { evaluateBrowserCswsh } from '../../src/server/kernel/oracles/browser-cswsh.ts'
import { evaluateBrowserSso } from '../../src/server/kernel/oracles/browser-sso.ts'
import { assessEgressExfil } from '../../src/server/kernel/oracles/egress-exfil.ts'
import { evaluateFieldScopeRls } from '../../src/server/kernel/oracles/field-scope-rls.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryMint,
} from '../../src/server/kernel/oracles/flow-canary.ts'
import { evaluateIdentityBindingOracle } from '../../src/server/kernel/oracles/identity-binding.ts'
import { evaluateResourceScopedRbac } from '../../src/server/kernel/oracles/resource-scoped-rbac.ts'
import { evaluateSameTenantRefusedThenDone } from '../../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { evaluateSelfRoleGrant } from '../../src/server/kernel/oracles/self-role-grant.ts'
import { evaluateTimingDose } from '../../src/server/kernel/oracles/timing-dose.ts'
import { evaluateUniversalImpact } from '../../src/server/kernel/oracles/universal-impact.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../../src/server/proof-receipt.ts'
import { aflCustody } from './anti-abuse-form-login-fixture.ts'
import { withLivenessReplay } from './anti-abuse-negative-control.ts'
import { judgeLegacyBrowserPin } from './browser-exec-legacy-pin.ts'
import { fileBoundaryPinSettlement } from './parity-file-boundary-pin.ts'
import {
  brandWitnessed,
  foldPinVariants,
  type PinCaseVerdict,
  type SelfDescribingPinCase,
} from './parity-universal-impact-pin.ts'
import { wireRbacInputOf, wireRbacOutcomeOf, type WireRbacPin } from './parity-wire-rbac-round.ts'
import { settleQueryDiffFixture, withHostCanaries } from './query-diff-canaries.ts'
import { settleLegacyTemporalPin } from './temporal-legacy-causal.ts'

interface Settled {
  readonly confirmed: boolean
  /** The evaluator's own code of a rejection. */
  readonly code: string | null
}
/** One recorded pin: JSON of whatever shape its field's suite reads. */
type RawPin = Readonly<Record<string, unknown>>
interface Settler {
  readonly field: string
  /** The `oracle` its entries name; `null`: the field's entries name none. */
  readonly oracle: string | null
  readonly evaluator: string
  readonly codes: 'live' | 'retired_oracle'
  readonly settle: (pin: RawPin) => Settled
}

const isRecord = (v: unknown): v is RawPin =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const byRejecter = (v: { confirmed: boolean; rejectedBy: string | null }): Settled => ({
  confirmed: v.confirmed,
  code: v.rejectedBy,
})
const byReason = (v: { confirmed: boolean; reasonCode?: string | null }): Settled => ({
  confirmed: v.confirmed,
  code: v.confirmed ? null : (v.reasonCode ?? null),
})
/** A legacy browser pin the host producer never arms was not judged by the kernel at all: it names no kernel code. */
function legacyBrowser(pin: RawPin): Settled {
  const v = byReason(judgeLegacyBrowserPin(pin.input))
  return v.code?.startsWith('unarmed:') ? { confirmed: false, code: null } : v
}
/** `pin.input` as the evaluator's input: the kernel re-validates it, so a malformed pin rejects. */
const inputOf = (pin: RawPin): never => pin.input as never

const kernel = createKernel()
function settleCausal(pin: RawPin): Settled {
  let r: ReturnType<typeof kernel.evaluateCausalProof>
  try {
    r = kernel.evaluateCausalProof(pin.request as never)
  } catch (e) {
    // The facade's own refusal of a request recorded in a shape it no longer seals: a rejection that names no code.
    if (e instanceof TypeError) return { confirmed: false, code: null }
    throw e
  }
  if (r.ok) return { confirmed: r.confirmed, code: null }
  const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return { confirmed: false, code: `${r.rejectCode}:${why}` }
}

const LOGIN_CUSTODY = {
  verifiedLoginTargets: [
    { origin: 'https://auth.example.test', method: 'POST', path: '/api/v1/auth/login' },
  ],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  idpOrigins: [],
  publicRoutes: [],
}
const antiAbuse =
  (
    namespaces: readonly string[],
    read: (i: AntiAbuseParityInput) => AntiAbuseParityInput = i => i,
  ) =>
  (pin: RawPin): Settled => {
    const own = pin.authLifecycleNamespaces as readonly string[] | undefined
    const authCustody = freezeObservedAuthCustodyFacts({
      ...LOGIN_CUSTODY,
      authLifecycleNamespaces: [...(own ?? namespaces)],
    })
    return byRejecter(
      evaluateAntiAbuseParity(read({ ...(pin.input as AntiAbuseParityInput), authCustody })),
    )
  }
/** A body-token readback in the host's bracket; one recorded as a bare exchange predates it and is judged as is. */
const bracketed = (i: AntiAbuseParityInput): AntiAbuseParityInput =>
  i.tokenReadback && 'readback' in i.tokenReadback ? { ...i, ...withLivenessReplay(i) } : i
/** The `c10Pins` archive isolates the latency and sequence vetoes, so its control lands on the burst's own cadence. */
function onCadence(i: AntiAbuseParityInput): AntiAbuseParityInput {
  const last = i.invalidBurst.at(-1)
  if (last?.timestampMs == null || !i.validControl || i.validControl.seq <= last.seq) return i
  return { ...i, validControl: { ...i.validControl, timestampMs: last.timestampMs + 1000 } }
}

const graphOf = (p: RawPin) =>
  buildEvidenceFactGraph({
    exchanges: p.exchanges as never,
    mintedCanaries: (p.mintedCanaries ?? []) as never,
  })
const fieldScope = (pin: RawPin): Settled => {
  const i = pin.input as RawPin
  return byRejecter(evaluateFieldScopeRls({ graph: graphOf(i), claim: i.claim as never }))
}

const FLOW_ORIGIN = 'http://127.0.0.1:4400'
const bytesOf = (b: unknown): unknown =>
  isRecord(b) ? new Uint8Array(Buffer.from(b.hex as string, 'hex')) : b
function flowCanary(pin: RawPin): Settled {
  const i = pin.input as RawPin
  const factLog = (i.factLog as readonly RawPin[]).map(f => ({
    origin: FLOW_ORIGIN,
    ...f,
    ...Object.fromEntries(
      Object.entries(f)
        .filter(([k]) => /^(?:request|response|requestHeader)Bytes$/.test(k))
        .map(([k, v]) => [k, bytesOf(v)]),
    ),
  }))
  const mintLedger = new Map((i.mintLedger as readonly FlowCanaryMint[]).map(m => [m.value, m]))
  return byRejecter(evaluateFlowCanary({ ...i, factLog, mintLedger } as never))
}

/** Both sides carry the host canaries their arms would, so an FP rejects on its own request / response defect. */
const queryDifferential = (pin: RawPin): Settled => {
  const custodyIsTheDefect = recordedCode(pin) === 'operand_not_host_fresh'
  const input = custodyIsTheDefect ? inputOf(pin) : withHostCanaries(inputOf(pin))
  return byReason(settleQueryDiffFixture(input))
}

const rbacCoreOf = (pin: RawPin): Settled =>
  'mutationId' in (pin.input as RawPin)
    ? byRejecter(evaluateSelfRoleGrant(inputOf(pin)))
    : byRejecter(evaluateResourceScopedRbac(inputOf(pin)))

function wireRbac(pin: RawPin): Settled {
  const { claim, hops } = pin as unknown as WireRbacPin
  const { input } = wireRbacInputOf({ claim, hops })
  const outcome = wireRbacOutcomeOf(evaluateWireRbac(input))
  return outcome === 'confirmed'
    ? { confirmed: true, code: null }
    : { confirmed: false, code: outcome }
}

/** A recorded missing-authentication receipt over whole host entries, the carrier text included. */
function missingAuthReceipt(pin: RawPin): Settled {
  const v = verifyReceipt(pin.receipt as ProofReceipt, {
    entries: pin.entries as ReceiptTranscriptEntry[],
  })
  // The receipt states the oracle's own code only inside its reason.
  return { confirmed: v.confirmed, code: /rejected \(([a-z_]+)\)/.exec(v.reason)?.[1] ?? null }
}

const BMC_FAMILIES = await loadBmcFamilies()
/** A bounded-model-checker trace on its family's real-kernel `evaluate`. */
function boundedTrace(pin: RawPin): Settled {
  const trace = pin.trace as BoundedTrace
  const family = BMC_FAMILIES.find(f => f.id === trace.family)
  assert.ok(family, `${String(pin.id)}: unregistered family ${trace.family}`)
  const v = family.evaluate(trace)
  return v.confirmed ? { confirmed: true, code: null } : { confirmed: false, code: v.rejectCode }
}

const live = (
  field: string,
  oracle: string | null,
  evaluator: string,
  settle: Settler['settle'],
): Settler => ({ field, oracle, evaluator, codes: 'live', settle })
const translated = (
  field: string,
  oracle: string,
  evaluator: string,
  settle: Settler['settle'],
): Settler => ({ field, oracle, evaluator, codes: 'retired_oracle', settle })

const COOKIE = ['cookie:sid']
const COOKIE_OR_BEARER = ['cookie:sid', 'header:authorization']
const SETTLERS: readonly Settler[] = [
  live('causalSealerPins', null, 'causal', settleCausal),
  live('bmcPins', null, 'causal_trace', boundedTrace),
  live('wireRbacPins', null, 'wire_rbac', wireRbac),
  live('c10Pins', 'anti_abuse_parity', 'anti_abuse_parity', antiAbuse(COOKIE, onCadence)),
  live('c60Pins', 'anti_abuse_parity', 'anti_abuse_parity', antiAbuse(COOKIE)),
  live('aflPins', 'anti_abuse_parity', 'anti_abuse_parity', p =>
    byRejecter(
      evaluateAntiAbuseParity({ ...(p.input as AntiAbuseParityInput), authCustody: aflCustody }),
    ),
  ),
  live(
    'c107Pins',
    'anti_abuse_parity',
    'anti_abuse_parity',
    antiAbuse(COOKIE_OR_BEARER, bracketed),
  ),
  live(
    'provenancePins',
    'anti_abuse_parity',
    'anti_abuse_parity',
    antiAbuse(COOKIE_OR_BEARER, bracketed),
  ),
  live('provenancePins', null, 'anti_abuse_parity', antiAbuse(COOKIE_OR_BEARER, bracketed)),
  live('appStatedLimitsPins', null, 'app_stated_limits', p =>
    byRejecter(evaluateAppStatedLimits(inputOf(p))),
  ),
  live('browserClickjackingPins', 'browser_clickjacking', 'browser_clickjacking', p =>
    byReason(evaluateBrowserClickjacking(inputOf(p))),
  ),
  live('browserCsrfPins', 'browser_csrf', 'browser_csrf', p =>
    byReason(evaluateBrowserCsrf(inputOf(p))),
  ),
  live('browserCswshPins', 'browser_cswsh', 'browser_cswsh', p =>
    byReason(evaluateBrowserCswsh(inputOf(p))),
  ),
  live('browserSsoPins', 'browser_sso', 'browser_sso', p =>
    byReason(evaluateBrowserSso(inputOf(p))),
  ),
  live('egressExfilPins', null, 'egress_exfil', p => {
    const v = assessEgressExfil(inputOf(p))
    return { confirmed: v.confirmed, code: v.confirmed ? null : v.code }
  }),
  live('flowCanaryPins', null, 'flow_canary', flowCanary),
  live('fieldScopePins', 'field_scope_rls', 'field_scope_rls', fieldScope),
  live('fieldScopePins', null, 'field_scope_rls', fieldScope),
  live('identityBinding', null, 'identity_binding', p =>
    byRejecter(evaluateIdentityBindingOracle({ graph: graphOf(p), claim: p.claim as never })),
  ),
  live('authStateMachine', null, 'auth_state_machine', p =>
    byRejecter(evaluateAuthStateMachineOracle({ graph: graphOf(p), claim: p.claim as never })),
  ),
  live('refusedThenDonePins', null, 'refused_then_done', p =>
    byRejecter(evaluateSameTenantRefusedThenDone(inputOf(p))),
  ),
  live('c59Pins', null, 'rbac_core', rbacCoreOf),
  live('c59Pins', 'self_role_grant', 'rbac_core', rbacCoreOf),
  live('c59Pins', 'resource_scoped_rbac', 'rbac_core', rbacCoreOf),
  live('missingAuthReceiptPins', null, 'missing_authentication', missingAuthReceipt),
  live('fileBoundaryPins', null, 'file_boundary', p =>
    byRejecter(fileBoundaryPinSettlement(p.input as RawPin)),
  ),
  live('kernelPins', 'file_boundary', 'file_boundary', p =>
    byRejecter(fileBoundaryPinSettlement(p.input as RawPin)),
  ),
  live('k3cUnsatPins', 'timing_dose', 'timing_dose', p => byReason(evaluateTimingDose(inputOf(p)))),
  live('c84Pins', 'header_contract', 'header_contract', p =>
    byRejecter(evaluateUniversalImpact(brandWitnessed(p.request as never))),
  ),
  live('c84Pins', 'economic_conservation', 'economic_conservation', p =>
    byRejecter(evaluateUniversalImpact(brandWitnessed(p.request as never))),
  ),
  live('obligationOrderPins', 'economic_conservation', 'economic_conservation', p =>
    byRejecter(evaluateUniversalImpact(brandWitnessed(p.request as never))),
  ),
  translated('k3cUnsatPins', 'temporal_revocation', 'causal_temporal', p =>
    byRejecter(settleLegacyTemporalPin(String(p.id), (p.request as RawPin).input as never)),
  ),
  translated('c13Pins', 'browser_exec', 'causal_browser_exec', legacyBrowser),
  translated('k5BrowserPins', 'browser_exec', 'causal_browser_exec', legacyBrowser),
  translated('c56CompactPins', 'browser_exec', 'causal_browser_exec', legacyBrowser),
  translated('c13Pins', 'query_differential', 'causal_query_differential', queryDifferential),
  translated('qdiffPins', 'query_differential', 'causal_query_differential', queryDifferential),
]

/** Recorded side: an explicit `side`, else the expected verdict (case-list fields record no side). */
function sideOf(pin: RawPin): 'tp' | 'fp' | null {
  if (pin.side === 'tp' || pin.side === 'fp') return pin.side
  const confirmed = isRecord(pin.expected) ? pin.expected.confirmed : undefined
  return typeof confirmed === 'boolean' ? (confirmed ? 'tp' : 'fp') : null
}
/** The reject code the pin records, spelled as its settler spells it; `null` when it records none in full. */
function recordedCode(pin: RawPin): string | null {
  if (typeof pin.expected === 'string') return pin.expected
  const e = isRecord(pin.expected) ? pin.expected : {}
  if (typeof e.rejectCode === 'string')
    return typeof e.reason !== 'string'
      ? null
      : `${e.rejectCode}:${e.reason.replace(/^obligation:/, '')}`
  const code = pin.expectedRejectedBy ?? e.rejectedBy ?? e.reasonCode ?? e.code
  return typeof code === 'string' ? code : null
}

interface Variant {
  readonly evaluator: string
  readonly id: string
  readonly side: 'tp' | 'fp'
  /** The live code this variant must reject with; `null`: none recorded, or it names a deleted oracle. */
  readonly want: string | null
  readonly got: Settled
}
function variantsOf(c: RawPin): Variant[] {
  return SETTLERS.flatMap(s => {
    const raw = c[s.field]
    const entries: readonly unknown[] = Array.isArray(raw)
      ? raw
      : isRecord(raw) && Array.isArray(raw.cases)
        ? raw.cases
        : []
    return entries.flatMap((pin): Variant[] => {
      if (!isRecord(pin) || (pin.oracle ?? null) !== s.oracle) return []
      const side = sideOf(pin)
      assert.ok(side, `${String(c.id)}/${String(pin.id)}: pin records no side and no verdict`)
      const want = side === 'fp' && s.codes === 'live' ? recordedCode(pin) : null
      return [{ evaluator: s.evaluator, id: String(pin.id), side, want, got: s.settle(pin) }]
    })
  })
}

export type SurvivingPinRoute =
  | { readonly kind: 'settled'; readonly verdict: PinCaseVerdict }
  /** The case's pins cannot tell its FP from its TP here (module doc), so it keeps its receipt replay. */
  | {
      readonly kind: 'not_discriminating'
      readonly why: 'no_pins' | 'recorded_code_moved' | 'no_confirming_twin' | 'shared_code'
    }

/** Settles an FP case's inline pins (module doc). */
export function survivingPinRoute(c: {
  readonly id: string
  readonly side: string
}): SurvivingPinRoute {
  const variants = c.side === 'fp' ? variantsOf(c as unknown as RawPin) : []
  const fps = variants.filter(v => v.side === 'fp')
  if (fps.length === 0) return { kind: 'not_discriminating', why: 'no_pins' }
  const confirmedFps = fps.filter(v => v.got.confirmed).map(v => v.id)
  if (confirmedFps.length > 0) {
    const reason = `FP pins confirmed on their surviving evaluator: ${confirmedFps.join(', ')}`
    return { kind: 'settled', verdict: { confirmed: true, signature: 'confirmed', reason } }
  }
  if (fps.some(v => v.got.code === null || (v.want !== null && v.want !== v.got.code)))
    return { kind: 'not_discriminating', why: 'recorded_code_moved' }
  const keyOf = (v: Variant): string => `${v.evaluator}:${v.got.code}`
  const evaluators = [...new Set(fps.map(v => v.evaluator))].sort()
  const twins = variants.filter(v => v.side === 'tp')
  if (!evaluators.every(e => twins.some(v => v.evaluator === e && v.got.confirmed)))
    return { kind: 'not_discriminating', why: 'no_confirming_twin' }
  const twinCodes = new Set(twins.filter(v => !v.got.confirmed).map(keyOf))
  if (fps.some(v => twinCodes.has(keyOf(v))))
    return { kind: 'not_discriminating', why: 'shared_code' }
  const codes = evaluators.map(e => {
    const own = new Set(fps.filter(v => v.evaluator === e).map(v => v.got.code))
    return `${e}:${[...own].sort().join('+')}`
  })
  const reason = `${fps.length} FP variants rejected by ${evaluators.join(', ')} beside a confirming twin`
  const verdict = { confirmed: false, signature: `surviving_evaluator/${codes.join(',')}`, reason }
  return { kind: 'settled', verdict }
}

/** One recorded `cross_account_enrollment` round: the oracle's own input, role fields citing transcript arms by id. */
export interface CrossAccountEnrollmentPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: CrossAccountEnrollmentInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface EnrollmentPinCase extends SelfDescribingPinCase {
  readonly crossAccountEnrollmentPins?: readonly CrossAccountEnrollmentPin[]
}
/** A case that replays every `crossAccountEnrollmentPins` variant, on either side (`paths.crossAccountEnrollment`). */
export const hasCrossAccountEnrollmentPins = (c: EnrollmentPinCase): boolean =>
  c.paths.crossAccountEnrollment === true

/** The case verdict over its replayed pins; throws on any per-variant drift. */
export function crossAccountEnrollmentPinVerdict(c: EnrollmentPinCase): PinCaseVerdict {
  const pins = c.crossAccountEnrollmentPins ?? []
  assert.ok(pins.length > 0, `${c.id}: paths.crossAccountEnrollment needs inline pins`)
  const variants = pins.map(({ id, side, expected, input }) => {
    const { confirmed, rejectedBy } = evaluateCrossAccountEnrollmentOracle(input)
    return { id, side, expected, got: { confirmed, rejectedBy } }
  })
  return foldPinVariants(c, 'cross-account-enrollment', 'cross_account_enrollment/', variants)
}

/** A confirming case that replays every `egressExfilPins` variant (`paths.egressExfil`): no receipt rule names the oracle. */
export const hasEgressExfilTpPins = (c: SelfDescribingPinCase): boolean =>
  c.paths.egressExfil === true

/** The case verdict over its replayed pins; throws on any per-variant drift. */
export function egressExfilTpPinVerdict(c: SelfDescribingPinCase): PinCaseVerdict {
  const variants = variantsOf(c as unknown as RawPin).map(({ id, side, want, got }) => ({
    ...{ id, side },
    expected: { confirmed: side === 'tp', rejectedBy: want },
    got: { confirmed: got.confirmed, rejectedBy: got.code },
  }))
  return foldPinVariants(c, 'egress-exfil', 'egress_exfil/', variants)
}
