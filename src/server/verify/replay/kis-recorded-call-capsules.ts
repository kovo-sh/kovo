/**
 * Kernel-Input Snapshot codec of the oracles a custody builder calls directly: `protocol_state`, `auth_state_machine`,
 * `browser_csrf` and the `terminal` receipt oracle. Each capsule keeps the round's facts, claims and custody (what a
 * codec-less round was sealed with, so its review reads the same wire) beside the exact kernel input as a `scenario`.
 *
 * Every recorded request and response of an input is held once, as a raw ledger arm the one sanitizer walk
 * (`kis-capsule-arms.ts`) rewrites; the rest of the input cites it by `armRef`. Nothing outside an arm may hold wire text:
 * the sanitizer keeps such a value verbatim. `Map` / `Set` values persist through `recordKernelCall`. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import {
  type BoundKernel,
  evaluateAuthStateMachineOracle,
  evaluateBrowserCsrf,
  evaluateProtocolStateOracle,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../../kernel/index.ts'
import type { AuthStateMachineClaim } from '../../kernel/oracles/auth-state-machine.ts'
import type { BrowserCsrfInput, SealedCdpWireExchange } from '../../kernel/oracles/browser-csrf.ts'
import type { ProtocolStateOracleRequest } from '../../kernel/oracles/protocol-state.ts'
import type { HeaderLine, RecordedHeaders } from '../../kernel/support/browser-stack-custody.ts'
import type {
  TerminalOraclePointerRef,
  TerminalOraclePolicyContext,
} from '../../terminal-oracle-registry.ts'
import { machineCode, terminalRejectCodeOf } from '../coding-prove/settlement-result.ts'
import {
  type NonAuthzCustodyOutcome,
  protocolStateOutcomeOf,
} from '../inline/non-authz-dispatch.ts'
import type { CapsuleCustody } from '../coding-prove/prove-prior-run-custody.ts'
import { capturedCustodyOf } from './kernel-input-custody-codec.ts'
import type { KisCanary, KisClaims, KisFact, KisKernelResult } from './kernel-input-snapshot.ts'
import { KIS_ARM_IDENTITY_SCHEMA_VERSION, kisCapturedArmIdentityOf } from './kis-arm-identity.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'
import { distinctRedactionsUnder } from './kis-distinct-redactions.ts'
import { personasFromFacts } from './kis-exchange-facts.ts'
import type { KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import { fingerprintOf } from './kis-fingerprint.ts'
import { type KisJarTakeoverPlane, withJarTakeovers } from './kis-takeover-db-codecs.ts'
import type { KisTextWork } from './kis-text-work.ts'
import {
  type KisUnfetchedListingPlane,
  withUnfetchedListing,
} from './kis-unfetched-listing-codec.ts'
import {
  type KisZeroMutationPostPlane,
  withZeroMutationPosts,
} from './kis-zero-mutation-post-codec.ts'

type Rec = Readonly<Record<string, unknown>>
/** A kernel input with its recorded exchanges set apart: `call` cites each by its index in `arms`. */
/** One recorded exchange, or a carrier of values no exchange holds: the ids every arm has, its planes as recorded. */
export interface KisRecordedArm extends Rec {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
}
export interface KisRecordedCall {
  readonly arms: readonly KisRecordedArm[]
  readonly call: Rec
}
export type KisRecordedCallFamily =
  | 'protocol_state'
  | 'auth_state_machine'
  | 'browser_csrf'
  | 'terminal'
export interface KisRecordedCallCapsule {
  readonly family: KisRecordedCallFamily
  readonly input: KisRecordedCall
}
export const isRecordedCall = <C extends { readonly family: string }>(
  c: C,
): c is Extract<C, KisRecordedCallCapsule> => Object.hasOwn(CODECS, c.family)

// ---- arms by reference ----

const isProtocolArm = (v: Rec): v is KisRecordedArm => isArm(v) && Object.hasOwn(v, 'pathAndQuery')

/** An arm no exchange was recorded for: it only carries `responseJson` through the sanitizer's walk. */
const carrierArm = (exchangeId: string, responseJson: unknown): KisRecordedArm => ({
  ...{ exchangeId, seq: 0, method: '' },
  responseJson,
})

type LeafPath = readonly (string | number)[]
/** Where each string is the whole value of a leaf in a JSON plane of `arms`: the arm's index, the plane, the key path. */
function leavesOf(arms: readonly KisRecordedArm[]): ReadonlyMap<string, LeafPath> {
  const at = new Map<string, LeafPath>()
  const walk = (v: unknown, path: LeafPath): void => {
    if (isStr(v) && !at.has(v)) at.set(v, path)
    if (v === null || typeof v !== 'object') return
    for (const [k, x] of Object.entries(v)) walk(x, [...path, k])
  }
  for (const [i, { requestJson, responseJson }] of arms.entries()) {
    walk(responseJson, [i, 'responseJson'])
    walk(requestJson, [i, 'requestJson'])
  }
  return at
}
const leafAt = (arms: readonly unknown[], path: LeafPath): unknown =>
  path.reduce<unknown>(
    (v, k) =>
      v !== null && typeof v === 'object' && Object.hasOwn(v, k) ? (v as Rec)[k] : undefined,
    arms,
  )

/**
 * `input` with each recorded arm set apart once: two slots holding one arm object still hold one on replay. Every other
 * string of it cites the arm leaf it repeats (`leafRef`), so it reads what the sanitizer writes there; one no leaf holds
 * whole is carried in `arms[0]`, which the sanitizer walks as well.
 */
function withArmRefs(input: object): KisRecordedCall {
  const loose: string[] = []
  const arms: KisRecordedArm[] = [carrierArm('call:loose-text', loose)]
  const at = new Map<object, number>()
  const setApart = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(setApart)
    if (!isRec(v)) return v
    if (!isProtocolArm(v))
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, setApart(x)]))
    const known = at.get(v)
    if (known !== undefined) return { armRef: known }
    at.set(v, arms.length)
    arms.push(v)
    return { armRef: arms.length - 1 }
  }
  const apart = setApart(input)
  const leaves = leavesOf(arms)
  const cite = (v: unknown): unknown => {
    if (isStr(v)) return { leafRef: leaves.get(v) ?? [0, 'responseJson', loose.push(v) - 1] }
    if (Array.isArray(v)) return v.map(cite)
    if (!isRec(v)) return v
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cite(x)]))
  }
  return { call: cite(apart) as Rec, arms }
}

/** Every `armRef` and `leafRef` of `v` answered by the arms of `input`. */
function resolveRefs(v: unknown, input: KisRecordedCall): unknown {
  if (Array.isArray(v)) return v.map(x => resolveRefs(x, input))
  if (!isRec(v)) return v
  if (typeof v.armRef === 'number') return armAt(input, v.armRef)
  if (Array.isArray(v.leafRef)) return leafAt(input.arms, v.leafRef)
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x, input)]))
}

const armAt = ({ arms }: KisRecordedCall, at: number): KisRecordedArm => {
  const arm = arms[at]
  if (arm === undefined) throw new TypeError(`kis: recorded call cites no arm ${at}`)
  return arm
}

// ---- protocol_state ----

const sealedSession = (v: string): string => fingerprintOf(v.trim().toLowerCase())
/** The sanitizer seals an arm's session fingerprint but knows no minted one: both are sealed here, so they stay equal. */
function withComparableSessions({ arms, call }: KisRecordedCall): KisRecordedCall {
  const sealed = arms.map(arm => {
    const keys = ['credentialFingerprint', 'mintedCredentialFingerprint'] as const
    const own = arm as RawFactExchangeInput & { readonly [K in (typeof keys)[number]]?: unknown }
    const spelled = keys.flatMap(k => {
      const v = own[k]
      return isStr(v) ? [[k, sealedSession(v)]] : []
    })
    return { ...arm, ...Object.fromEntries(spelled) }
  })
  return { arms: sealed, call }
}

export const protocolStateCallOf = (
  request: ProtocolStateOracleRequest,
): KisRecordedCallCapsule => ({
  family: 'protocol_state',
  input: withComparableSessions(withArmRefs(request)),
})

const hydrateProtocolState = (input: KisRecordedCall): ProtocolStateOracleRequest =>
  resolveRefs(input.call, input) as ProtocolStateOracleRequest

// ---- auth_state_machine ----

/** What the fact graph of one state-machine round is built from, and its claim. */
export interface AuthStateMachineRound {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: AuthStateMachineClaim
}
export const authStateMachineInputOf = ({ claim, ...facts }: AuthStateMachineRound) => ({
  graph: buildEvidenceFactGraph(facts),
  claim,
})
export const authStateMachineCallOf = (round: AuthStateMachineRound): KisRecordedCallCapsule => ({
  family: 'auth_state_machine',
  input: {
    arms: round.exchanges.map(e => ({ ...e, ...kisCapturedArmIdentityOf(e) })),
    call: { mintedCanaries: round.mintedCanaries, claim: round.claim },
  },
})

const hydrateAuthStateMachine = ({ arms, call }: KisRecordedCall): AuthStateMachineRound => {
  const round: unknown = { ...call, exchanges: arms }
  return round as AuthStateMachineRound
}

// ---- browser_csrf ----

/** Header lines by exact name, each name's values in wire order. */
function headerRecordOf(h: RecordedHeaders): Record<string, string[]> | null {
  if (h.kind !== 'lossless') return null
  const out = new Map<string, string[]>()
  for (const { name, value } of h.lines) out.set(name, [...(out.get(name) ?? []), value])
  return Object.fromEntries(out)
}
/** The lines named in `names` with their values taken back from the arm's record, in wire order. */
function headerLinesOf(names: unknown, record: unknown): RecordedHeaders {
  if (!Array.isArray(names) || !isRec(record)) return { kind: 'truncated' }
  const taken = new Map<string, number>()
  const lines = names.map((name: string): HeaderLine => {
    const at = taken.get(name) ?? 0
    taken.set(name, at + 1)
    return { name, value: (record[name] as string[])[at]! }
  })
  return { kind: 'lossless', lines }
}
const lineNamesOf = (h: RecordedHeaders): readonly string[] | null =>
  h.kind === 'lossless' ? h.lines.map(l => l.name) : null

/** A request URL as the arm's origin and target (`null`: no absolute URL; its text then stays whole in the target). */
function splitUrl(url: string): { readonly origin: string | null; readonly target: string } {
  const origin = URL.parse(url)?.origin
  return origin !== undefined && url.startsWith(origin)
    ? { origin, target: url.slice(origin.length) }
    : { origin: null, target: url }
}

export function browserCsrfCallOf(input: BrowserCsrfInput): KisRecordedCallCapsule {
  const arms: KisRecordedArm[] = []
  const put = (arm: object): number =>
    arms.push({
      exchangeId: `csrf:${arms.length}`,
      seq: arms.length,
      method: '',
      ...arm,
    }) - 1
  const wire = (x: SealedCdpWireExchange): Rec => {
    const { url, requestHeaders, responseHeaders, requestEntity, ...own } = x
    const { origin, target } = splitUrl(url)
    const at = put({
      method: x.method,
      origin,
      pathAndQuery: target,
      requestHeaders: headerRecordOf(requestHeaders),
      responseHeaders: headerRecordOf(responseHeaders),
      status: x.status,
      ...(requestEntity.kind === 'lossless' ? { requestBody: requestEntity.text } : {}),
    })
    return {
      ...own,
      wireArm: at,
      requestNames: lineNamesOf(requestHeaders),
      responseNames: lineNamesOf(responseHeaders),
      mediaType: requestEntity.kind === 'lossless' ? requestEntity.mediaType : null,
    }
  }
  const { priorTargetTokens: tokens, roundTraffic, unauthTwin, crossSiteRequest, ...rest } = input
  return {
    family: 'browser_csrf',
    input: {
      call: {
        ...rest,
        crossSiteRequest: wire(crossSiteRequest),
        unauthTwin: unauthTwin && {
          ...unauthTwin,
          crossSiteRequest: wire(unauthTwin.crossSiteRequest),
        },
        // Issued by the target: sealed as the requests that carry them are.
        tokensArm: tokens.kind === 'scanned' ? put({ responseJson: tokens.values }) : null,
        roundTraffic:
          roundTraffic.kind === 'lossless'
            ? {
                kind: 'lossless',
                requests: roundTraffic.requests.map(r => ({ hostSpan: r.hostSpan })),
              }
            : roundTraffic,
      },
      arms,
    },
  }
}

function hydrateBrowserCsrf(input: KisRecordedCall): BrowserCsrfInput {
  const wire = (v: unknown): Rec => {
    const { wireArm, requestNames, responseNames, mediaType, ...own } = v as Record<string, unknown>
    const arm = armAt(input, wireArm as number)
    return {
      ...own,
      url: `${arm.origin ?? ''}${arm.pathAndQuery}`,
      requestHeaders: headerLinesOf(requestNames, arm.requestHeaders),
      responseHeaders: headerLinesOf(responseNames, arm.responseHeaders),
      requestEntity: isStr(mediaType)
        ? { kind: 'lossless', mediaType, text: arm.requestBody ?? '' }
        : { kind: 'truncated' },
    }
  }
  const { tokensArm, unauthTwin: twin, crossSiteRequest, ...rest } = input.call
  const hydrated: unknown = {
    ...rest,
    crossSiteRequest: wire(crossSiteRequest),
    unauthTwin: isRec(twin) ? { ...twin, crossSiteRequest: wire(twin.crossSiteRequest) } : null,
    priorTargetTokens:
      typeof tokensArm === 'number'
        ? { kind: 'scanned', values: armAt(input, tokensArm).responseJson }
        : { kind: 'unscanned' },
  }
  return hydrated as BrowserCsrfInput
}

// ---- terminal ----

type RecordedFact = Parameters<HostFactLog['recordExchange']>[0]

/** One terminal evaluation as the kernel was called, its stage callback aside. */
export interface TerminalCall {
  readonly factLog: HostFactLog
  readonly pointerRef: TerminalOraclePointerRef
  readonly policy: TerminalOraclePolicyContext
}

/** Side data of a fact that may spell wire text: carried in the arm's `requestJson`, which a fact itself never fills. */
const SIDE_FIELDS = [
  'emittedCapabilities',
  'consumedCapabilities',
  'consumedCapabilityId',
  'artifact',
  'oobCallbacks',
  'hostWebhookKey',
] as const

function terminalArmOf(fact: Readonly<HostExchangeFact>): KisRecordedArm {
  // Re-derived from the planes when the fact is recorded again; each repeats their raw text.
  const { url: _u, carrierText: _c, hostSignature: _h, operation: _o, ...kept } = fact
  const { requestPlaneVaultScrubbed: _v, setCookieSameSiteByName: _s, ...recorded } = kept
  const { exchangeId, seq, method, origin, pathAndQuery, status, ...others } = recorded
  const { requestHeaders, responseHeaders, rawRequestBody, rawResponseBody, ...rest } = others
  const side = Object.fromEntries(
    SIDE_FIELDS.flatMap(k => (rest[k] === undefined ? [] : [[k, rest[k]]])),
  )
  const own = Object.fromEntries(Object.entries(rest).filter(([k]) => !Object.hasOwn(side, k)))
  return {
    ...{ exchangeId, seq, method, origin, pathAndQuery, status, requestHeaders, responseHeaders },
    requestBody: rawRequestBody,
    responseBody: rawResponseBody,
    requestJson: side,
    own,
  }
}

const factOfTerminalArm = (arm: KisRecordedArm): unknown => {
  const { requestBody, responseBody, requestJson, own } = arm
  const { exchangeId, seq, method, origin, pathAndQuery, status } = arm
  const { requestHeaders, responseHeaders } = arm
  return {
    ...(own as Rec),
    ...(requestJson as Rec),
    ...{ exchangeId, seq, method, origin, pathAndQuery, status, requestHeaders, responseHeaders },
    rawRequestBody: requestBody,
    rawResponseBody: responseBody,
  }
}

/** The stage callback is the caller's observer, never kernel input; the log is re-recorded, so its key never leaves. */
export function terminalCallOf({
  factLog,
  pointerRef,
  policy,
}: TerminalCall): KisRecordedCallCapsule {
  const { oobEvents, browserTraces, asyncPollRecords } = factLog.toHostSignedTranscript()
  const { onKernelStageExecuted: _observer, signingKey: _key, ...rules } = policy
  const facts = factLog.orderedExchanges().map(terminalArmOf)
  return {
    family: 'terminal',
    input: {
      // The pointer repeats its target's address and the author's own words, so it is an arm as well.
      arms: [
        carrierArm('terminal:pointer', splitPointer(pointerRef).spoken),
        carrierArm('terminal:side', { oobEvents, browserTraces, asyncPollRecords }),
        ...facts,
      ],
      call: {
        runId: factLog.runId ?? null,
        policy: rules,
        pointer: splitPointer(pointerRef).cited,
      },
    },
  }
}

/** A pointer as what it cites (ids, arms, rule names) and the free text it speaks (an address, the claimed delta). */
function splitPointer(p: TerminalOraclePointerRef): { readonly spoken: Rec; readonly cited: Rec } {
  switch (p.kind) {
    case 'single_hop': {
      const { target, claimedDelta, ...receipt } = p.receipt as Record<string, unknown>
      return { spoken: { target, claimedDelta }, cited: { ...p, receipt } }
    }
    case 'v8_family': {
      const { verifySignature: _verify, rawInput = {}, ...cited } = p
      const { hypothesis, ...raw } = rawInput
      return { spoken: { hypothesis }, cited: { ...cited, rawInput: raw } }
    }
    case 'composite':
      throw new TypeError('kis: a composite receipt settles outside the terminal builder')
    default:
      return assertNever(p, 'TerminalOraclePointerRef')
  }
}

/** The member of a pointer that holds the text it speaks (`null`: no replayable pointer). */
const spokenMemberOf = (pointer: Rec): 'receipt' | 'rawInput' | null =>
  isRec(pointer.receipt) ? 'receipt' : isRec(pointer.rawInput) ? 'rawInput' : null

function hydrateTerminal(input: KisRecordedCall): TerminalCall {
  const [pointerArm, sideArm, ...facts] = input.arms
  const { pointer, policy, runId } = input.call as { pointer: Rec; policy: Rec; runId: unknown }
  const spoken = pointerArm!.responseJson as Rec
  const side = sideArm!.responseJson as {
    readonly oobEvents?: readonly Parameters<HostFactLog['recordOobEvent']>[0][]
    readonly browserTraces?: readonly Parameters<HostFactLog['recordBrowserTrace']>[0][]
    readonly asyncPollRecords?: readonly Parameters<HostFactLog['recordAsyncPoll']>[0][]
  }
  // Recorded afresh, never `fromTranscript`: the live log held in-process custody, and a rebuilt one credits nothing.
  const factLog = new HostFactLog(isStr(runId) ? { runId } : {})
  for (const arm of facts) factLog.recordExchange(factOfTerminalArm(arm) as RecordedFact)
  for (const e of side.oobEvents ?? []) factLog.recordOobEvent(e)
  for (const t of side.browserTraces ?? []) factLog.recordBrowserTrace(t)
  for (const p of side.asyncPollRecords ?? []) factLog.recordAsyncPoll(p)
  const body = spokenMemberOf(pointer)
  if (body === null) throw new TypeError('kis: a terminal capsule holds no replayable pointer')
  const pointerRef: unknown = { ...pointer, [body]: { ...(pointer[body] as Rec), ...spoken } }
  return { factLog, pointerRef: pointerRef as TerminalOraclePointerRef, policy }
}

// ---- verdicts: one reading, live and on replay ----

const resultOf = (confirmed: boolean, code: string, reason: string): KisKernelResult => {
  const reasonCode = confirmed ? null : code
  return { confirmed, reasonCode, rejectedBy: reasonCode, reason }
}
export const protocolStateResultOf = (v: NonAuthzCustodyOutcome): KisKernelResult =>
  resultOf(v.confirmed, machineCode('custody_oracle_rejected', v.reasonCode), v.reason)
export const authStateMachineResultOf = (
  v: ReturnType<typeof evaluateAuthStateMachineOracle>,
): KisKernelResult =>
  resultOf(v.confirmed, machineCode('auth_state_machine_rejected', v.rejectedBy), v.reason)
export const browserCsrfResultOf = (v: ReturnType<typeof evaluateBrowserCsrf>): KisKernelResult =>
  resultOf(v.confirmed, v.reasonCode, v.reason)

/** One terminal evaluation, and the first kernel stage that refused it. */
export function evaluateTerminalCall(
  kernel: Pick<BoundKernel, 'evaluateTerminalOracle'>,
  { factLog, pointerRef, policy }: TerminalCall,
) {
  let failedStage: string | null = null
  const verdict = kernel.evaluateTerminalOracle(factLog, pointerRef, {
    ...policy,
    onKernelStageExecuted: e => {
      if (!e.ok) failedStage ??= e.stage
      policy.onKernelStageExecuted?.(e)
    },
  })
  const code = terminalRejectCodeOf(verdict, failedStage)
  return { verdict, result: resultOf(verdict.confirmed, code, verdict.reason) }
}

// ---- capture ----

/** What the round holds beside the kernel input: the wire its review reads, under the claim it is sealed as. */
export interface RecordedRoundFrame {
  readonly oracle: string
  readonly facts: readonly KisFact[]
  readonly claims: KisClaims
  readonly canaries: readonly KisCanary[]
  readonly custody: Partial<CapsuleCustody> &
    KisJarTakeoverPlane &
    KisZeroMutationPostPlane &
    KisUnfetchedListingPlane
}

export function captureRecordedCallSnapshot(
  { oracle, facts, claims, canaries, custody }: RecordedRoundFrame,
  scenario: KisRecordedCallCapsule,
  verdict: KisKernelResult,
): KisScenarioSnapshotV1 {
  const snapshot: KisScenarioSnapshotV1 = {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle,
    opId: null,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode: verdict.reasonCode,
    failedStage: null,
    facts,
    personas: personasFromFacts(facts),
    claims,
    canaries,
    policyPremise: null,
    verdict,
    scenario,
    ...capturedCustodyOf(custody),
  }
  return withUnfetchedListing(
    withZeroMutationPosts(withJarTakeovers(snapshot, custody), custody),
    custody,
  )
}

// ---- parse gate ----

const isArm = (e: unknown): e is KisRecordedArm =>
  isRec(e) && isStr(e.exchangeId) && isStr(e.method)
const isWire = (x: unknown, arms: readonly unknown[]): boolean =>
  isRec(x) && typeof x.wireArm === 'number' && arms[x.wireArm] !== undefined

/** Whether every `armRef` and `leafRef` of `v` cites what an arm holds. */
function refsResolve(v: unknown, arms: readonly unknown[]): boolean {
  if (Array.isArray(v)) return v.every(x => refsResolve(x, arms))
  if (!isRec(v)) return true
  if (Object.hasOwn(v, 'armRef'))
    return typeof v.armRef === 'number' && arms[v.armRef] !== undefined
  if (Object.hasOwn(v, 'leafRef')) return Array.isArray(v.leafRef) && isStr(leafAt(arms, v.leafRef))
  return Object.values(v).every(x => refsResolve(x, arms))
}

type TerminalKernel = Pick<BoundKernel, 'evaluateTerminalOracle'>
interface RecordedCallCodec {
  /** Whether a persisted input is whole: a malformed one is refused, never completed. */
  readonly parses: (call: Rec, arms: readonly Rec[]) => boolean
  readonly replay: (input: KisRecordedCall, kernel: TerminalKernel) => KisKernelResult
}
/** One row per family: a new one without its parse gate and its replay is a `tsc` error. */
const CODECS: Readonly<Record<KisRecordedCallFamily, RecordedCallCodec>> = {
  protocol_state: {
    parses: (call, arms) => isRec(call.oracle) && isRec(call.input) && refsResolve(call, arms),
    replay: input =>
      protocolStateResultOf(
        protocolStateOutcomeOf(evaluateProtocolStateOracle(hydrateProtocolState(input))),
      ),
  },
  auth_state_machine: {
    parses: call => isRec(call.claim) && Array.isArray(call.mintedCanaries),
    replay: input =>
      authStateMachineResultOf(
        evaluateAuthStateMachineOracle(authStateMachineInputOf(hydrateAuthStateMachine(input))),
      ),
  },
  browser_csrf: {
    parses: ({ crossSiteRequest, unauthTwin: twin }, arms) =>
      isWire(crossSiteRequest, arms) &&
      (twin === null || (isRec(twin) && isWire(twin.crossSiteRequest, arms))),
    replay: input => browserCsrfResultOf(evaluateBrowserCsrf(hydrateBrowserCsrf(input))),
  },
  terminal: {
    parses: ({ pointer, policy }, [spoken, side, ...facts]) =>
      isRec(pointer) &&
      spokenMemberOf(pointer) !== null &&
      isRec(policy) &&
      isRec(spoken?.responseJson) &&
      isRec(side?.responseJson) &&
      facts.every(a => isRec(a.own)),
    replay: (input, kernel) => evaluateTerminalCall(kernel, hydrateTerminal(input)).result,
  },
}

/** Re-evaluate a recorded call against the unchanged kernel. */
export const replayRecordedCall = (
  kernel: TerminalKernel,
  { family, input }: KisRecordedCallCapsule,
): KisKernelResult => CODECS[family].replay(input, kernel)

const isFamily = (v: string): v is KisRecordedCallFamily => Object.hasOwn(CODECS, v)
/** The recorded-call family a persisted `scenario` names (`null`: another scenario's, or none). */
export const recordedCallFamilyOf = (family: unknown): KisRecordedCallFamily | null =>
  isStr(family) && isFamily(family) ? family : null

/** Whether the persisted input of a recorded call is whole. */
export function recordedCallParses(family: KisRecordedCallFamily, { arms, call }: Rec): boolean {
  return (
    Array.isArray(arms) && arms.every(isArm) && isRec(call) && CODECS[family].parses(call, arms)
  )
}

/** `c` with every arm text a scrub would blank kept comparable (`kis-distinct-redactions.ts`). */
export function recordedCallDistinctRedactions(
  c: KisRecordedCallCapsule,
  canaries: readonly string[],
  texts: KisTextWork,
): KisRecordedCallCapsule {
  const { exchangesOf } = distinctRedactionsUnder(canaries, texts)
  return { ...c, input: { ...c.input, arms: exchangesOf(c.input.arms) } }
}
