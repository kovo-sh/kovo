/**
 * Direct `FindingSink` persistence of a `CodingProveHost` kernel confirmation (Bitter-Lesson Purge #3 Lens 02): a
 * 2-round proof-script confirmation (`settlement: 'two_round'`) — the seam's ONE settlement path (no `verifyFinding`
 * re-settlement).
 * Any canonical prove route (`cross_tenant_read` ... `auth_state_machine`) persists under the class the kernel
 * settled — the route's kernel vulnClass or a host-settled sub-class (`sqli_error`, `nosqli`, `cmdi`, ...) —
 * attributed verbatim; an exact-id kernel class the host settles outside the route table (registered v8 family or
 * terminal oracle spec) persists under its own id. The untouched confirmation kernel already confirmed over
 * host-recorded fact-log exchanges, so this projects that receipt onto the run's one persistence authority. It never
 * adjudicates and never mints a verdict: the kernel's own `confirmed` is relayed verbatim, and a receipt the kernel did
 * not confirm, naming no canonical route, citing no exchange (outside a `browser_exec` executing page or a
 * `browser_cswsh` WebSocket endpoint), or citing ANY exchange, OOB event (or a decisive probe) absent from the run fact
 * log fails closed (`null`, nothing persisted). The kernel-cited OOB event ids and the host-resolved
 * actor of the decisive probe persist on the receipt, so CVSS never scores an authenticated actor `PR:N`:
 * only a probe the fact log proves credential-free persists as `anonymous`; ambiguous provenance is `unattested`.
 * The persisted ref carries the receipt's calibration (the FindingSink's CVSS band / score + settled primitive) for the
 * run-shared receipt capsule (`shared-plane-receipts.ts`).
 * A 2-round proof whose confirming round settled the caller's oracle through a kernel-confirmed `kovo.chain` composite
 * (`chain_composite` target, minted only by `prove-chain-settlement.ts`) persists as a `composite` FindingSink outcome:
 * attributed to the chain's last HTTP hop, graded by `gradeComposite` over the chain's host-fact grade input, and
 * refused unless every chain hop / control exchange is cited and recorded and the persisted class IS the kernel-verified
 * terminal class.
 */
import {
  httpMethods,
  type CodeLocation,
  type HttpMethod,
  type SecondaryEndpointAnchor,
} from '../../../domain.ts'
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import type { MutationIdentity } from '../../core/dedup/finding-fingerprint.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { requestMethodOf } from '../../core/http/request-method.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { mintOperationKey, withOperationSuffix } from '../../protocol/operation-key.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  confirmedCvssOf,
  findingPlacesOf,
  kernelCustodyReceiptRow,
  kernelCustodyTenancyOf,
  type ConfirmedSeverityInput,
  type KernelCustodyActor,
} from '../../verify/confirmed-finding-copy.ts'
import type { FindingSink } from '../../verify/finding-sink.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { confirmedPairingOf } from '../../verify/coding-prove/oracle-spec-compile.ts'
import { spec as BROWSER_CSRF_ROUTE } from '../../verify/coding-prove/oracles/browser_csrf.route.ts'
import { spec as BROWSER_SSO_ROUTE } from '../../verify/coding-prove/oracles/browser_sso.route.ts'
import { carrierSlot } from '../../verify/coding-prove/prove-exchange-custody.ts'
import { routeSettlesNonAuthz } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { createProveHostKernel } from '../../verify/coding-prove/prove-host-ports.ts'
import {
  confirmedChainCompositeOf,
  type ConfirmedChainComposite,
} from '../../verify/coding-prove/prove-chain-settlement.ts'
import { wsEndpointOf } from '../../verify/coding-prove/prove-cross-site-cswsh.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import { agentProofAttribution } from '../../verify/inline/exec-verify-finding-identity.ts'
import {
  confirmedDispatchOf,
  UNDECLARED_OPERATIONS,
  type OperationReader,
} from '../../verify/confirmed-dispatch.ts'
import { resolveConfirmedOpId } from '../../verify/confirmed-finding-identity.ts'
import { NO_FINDING_PLACES, type FindingPlaceReader } from './finding-place.ts'
import { assertNever } from './seam-contracts.ts'
import { navigatedTargetIn } from './seam-verdict-target-route.ts'
import type {
  CalibratedHostReceiptRef,
  HostReceiptCalibration,
  HostReceiptRef,
} from './shared-plane-receipts.ts'

/** One host-confirmed prove receipt, as the seam kernel port hands it over (host facts only, no worker prose). */
export interface HostConfirmedProofReceipt {
  /** Canonical prove route, or an exact-id kernel class outside the route table; an alias or unknown name fails closed. */
  readonly oracle: string
  /** The confirming round's settled class (route kernel vulnClass or sub-class): the persisted finding's class. */
  readonly vulnClass: string
  /** The prove host kernel's own 2-round verdict, relayed verbatim (never minted here); `false` fails closed. */
  readonly confirmed: boolean
  /** Kernel confirmation code of the confirming round. */
  readonly reasonCode: string
  /** Host exchange ids both confirming rounds cited (fact-log ids); every one must be recorded in the run fact log. */
  readonly exchangeIds: readonly string[]
  /** Host OOB callback event ids the confirming rounds' kernel receipts cited; every one must be in the run fact log. */
  readonly oobEventIds: readonly string[]
  /** What the persisted finding is attributed to (decisive probe exchange, executing page, WebSocket endpoint, ...). */
  readonly target: HostReceiptTarget
  readonly hypothesis?: string
  /** How the kernel confirmed it: 2 isolated proof-script rounds. */
  readonly settlement: HostReceiptSettlement
  /** `kovo-run --parent-receipt` lineage ids; the FindingSink validates them run-scoped (never a kernel premise). */
  readonly parentReceiptIds?: readonly string[]
}

export type HostReceiptSettlement = 'two_round'

/** The host-attested page a `browser_exec` probe navigation executed on (concrete path, sink nonce masked). */
export interface HostReceiptExecutingPage {
  readonly navigationId: string
  readonly origin: string
  readonly path: string
}

/** The host-attested target endpoint of the socket a `browser_cswsh` round confirmed on (read off CDP, query dropped). */
export interface HostReceiptWebSocketEndpoint {
  readonly socketHandle: string
  /** The handshake's http(s) origin (`wsEndpointOf(wsUrl)`). */
  readonly origin: string
  readonly path: string
  readonly wsUrl: string
}

/**
 * Attribution target of a confirmed receipt. `browser_exec` confirms on a navigation, so its finding names the
 * executing page (never an HTTP hop that merely came last); `browser_cswsh` confirms on a WebSocket, so its finding
 * names the socket's endpoint (never an `observe` readback hop); `browser_csrf` confirms on a cross-site page's request, so
 * its finding names that request (never a readback hop either), as does `browser_sso` on a page-minted callback; every
 * other route names its decisive probe exchange, else
 * the last cited exchange. `unattributed`: the round named a page or socket the host cannot read (fails closed).
 * `chain_composite`: the round settled through a kernel-confirmed composite chain (attributed to its last HTTP hop).
 * `sentinel_probe`: a decisive probe exchange whose round crossed to a file or directory the host planted.
 */
export type HostReceiptTarget =
  | { readonly kind: 'probe_exchange'; readonly exchangeId: string }
  | {
      readonly kind: 'sentinel_probe'
      readonly exchangeId: string
      readonly sentinel: PlantedSentinel
    }
  | { readonly kind: 'executing_page'; readonly page: HostReceiptExecutingPage }
  | { readonly kind: 'websocket_endpoint'; readonly endpoint: HostReceiptWebSocketEndpoint }
  | { readonly kind: 'navigated_request'; readonly target: ProofNavigatedTarget }
  | { readonly kind: 'last_cited_exchange' }
  | { readonly kind: 'unattributed' }
  | { readonly kind: 'chain_composite'; readonly chain: ConfirmedChainComposite }

/** How a request names a host-planted path: its random parent directory alone, and that directory with its entry. */
interface PlantedSentinel {
  readonly directory: string
  readonly location: string
}

const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.length > 0

/** The sentinel a round's `sentinelPath` names; a path with no parent directory names none. */
function plantedSentinelOf(raw: unknown): PlantedSentinel | null {
  if (!isNonEmptyString(raw)) return null
  const [directory, entry] = raw.split('/').slice(-2)
  return directory && entry ? { directory, location: `${directory}/${entry}` } : null
}

function executingPageOf(raw: unknown): HostReceiptExecutingPage | null {
  if (raw === null || typeof raw !== 'object') return null
  const { navigationId, origin, path } = raw as Record<string, unknown>
  if (!isNonEmptyString(navigationId) || !isNonEmptyString(origin) || !isNonEmptyString(path)) {
    return null
  }
  if (!/^https?:\/\//i.test(origin) || !URL.canParse(origin) || new URL(origin).origin !== origin) {
    return null
  }
  return path.startsWith('/') ? { navigationId, origin, path } : null
}

/** The endpoint a round's `websocketEndpoint` names: its origin and path must be the ones of its own `wsUrl`. */
function websocketEndpointOf(raw: unknown): HostReceiptWebSocketEndpoint | null {
  if (raw === null || typeof raw !== 'object') return null
  const { socketHandle, origin, path, wsUrl } = raw as Record<string, unknown>
  if (!isNonEmptyString(socketHandle) || !isNonEmptyString(wsUrl)) return null
  const reached = wsEndpointOf(wsUrl)
  return reached !== null && reached.origin === origin && reached.path === path
    ? { socketHandle, ...reached, wsUrl }
    : null
}

/** The host-attested ids the confirming round recorded under `field`; anything else names none. */
function recordedIdsOf(
  round: Readonly<Record<string, unknown>>,
  field: 'navigationIds' | 'socketHandles',
): ReadonlySet<string> {
  const ids = round[field]
  return new Set(Array.isArray(ids) ? ids.filter(isNonEmptyString) : [])
}

/**
 * The attribution target of a 2-round proof: the confirming round's host-minted confirmed composite chain, else its
 * host-recorded executing page, WebSocket endpoint or navigated cross-site request when its settlement named one, else the host's decisive probe
 * exchange, else the last cited exchange. A page whose navigation (or an endpoint whose socket) the round never recorded
 * is `unattributed` (fails closed), never a page the host did not navigate or a socket it did not seal.
 */
export function hostReceiptTargetOf(
  confirmingRound: Readonly<Record<string, unknown>> | null,
  probeExchangeId: string | null,
): HostReceiptTarget {
  const chain = confirmedChainCompositeOf(confirmingRound)
  if (chain) return { kind: 'chain_composite', chain }
  if (confirmingRound && Object.hasOwn(confirmingRound, 'executingPage')) {
    const page = executingPageOf(confirmingRound['executingPage'])
    return page && recordedIdsOf(confirmingRound, 'navigationIds').has(page.navigationId)
      ? { kind: 'executing_page', page }
      : { kind: 'unattributed' }
  }
  if (confirmingRound && Object.hasOwn(confirmingRound, 'websocketEndpoint')) {
    const endpoint = websocketEndpointOf(confirmingRound['websocketEndpoint'])
    return endpoint && recordedIdsOf(confirmingRound, 'socketHandles').has(endpoint.socketHandle)
      ? { kind: 'websocket_endpoint', endpoint }
      : { kind: 'unattributed' }
  }
  if (confirmingRound && Object.hasOwn(confirmingRound, 'navigatedTarget')) {
    const target = navigatedTargetIn(confirmingRound['navigatedTarget'])
    return target ? { kind: 'navigated_request', target } : { kind: 'unattributed' }
  }
  if (!probeExchangeId) return { kind: 'last_cited_exchange' }
  const sentinel = plantedSentinelOf(confirmingRound?.['sentinelPath'])
  return sentinel
    ? { kind: 'sentinel_probe', exchangeId: probeExchangeId, sentinel }
    : { kind: 'probe_exchange', exchangeId: probeExchangeId }
}

/** Receipt prose of a composite chain or a 2-round confirmation (reason / severity rationale / recheck). */
function settlementCopy(r: HostConfirmedProofReceipt): {
  readonly confirmedBy: string
  readonly rationale: string
  readonly recheck: string
} {
  if (r.target.kind === 'chain_composite') {
    const { chainId } = r.target.chain.receipt
    return {
      confirmedBy: `Confirmed by the coding prove host kernel (${r.oracle}) as composite chain ${chainId}`,
      rationale: `Kernel-confirmed composite chain (${r.oracle}), graded from host persona / tenant facts.`,
      recheck: `Re-run the stored proof script (${r.oracle}) so the kernel re-judges the composite chain.`,
    }
  }
  return {
    confirmedBy: `Confirmed by the coding prove host kernel (${r.oracle}) in 2 isolated rounds`,
    rationale: `Confirmed 2x by the coding prove host confirmation kernel (${r.oracle}).`,
    recheck: `Re-run the stored proof script (${r.oracle}) for two isolated host rounds.`,
  }
}

/**
 * The grading arm of a host receipt (the same arm `FindingSink.confirm` calibrates the persisted row with). A
 * composite chain grades `composite` over its host-fact grade input (never single-hop scoring of its terminal); any
 * other receipt confirms one kernel-judged operation over a host-built receipt, so it grades `single_hop`.
 */
function hostReceiptSeverityInputOf(
  r: HostConfirmedProofReceipt,
  method: HttpMethod,
  receipt: ReturnType<typeof kernelCustodyReceiptRow>,
): ConfirmedSeverityInput {
  if (r.target.kind === 'chain_composite')
    return { kind: 'composite', composite: r.target.chain.grade }
  return { kind: 'single_hop', vulnClass: r.vulnClass, method, receipt, hostCustody: true }
}

/** A persisted ref's FindingSink calibration as a confirmed `ProofScriptOutcome` field (none on an uncalibrated ref). */
export function calibrationFieldOf(ref: HostReceiptRef): {
  readonly calibration?: HostReceiptCalibration
} {
  return 'calibration' in ref ? { calibration: ref.calibration } : {}
}

/** `bindHostReceiptPersistence` always returns the calibrated arm of {@link HostReceiptRef}. */
export type PersistHostConfirmedReceipt = (
  receipt: HostConfirmedProofReceipt,
  /** Names the function in the source that answered a request; the run's own reader, never the receipt's word. */
  placeOf: FindingPlaceReader,
  /** The run's surface ledger reading a request: which pairs of its query or form name a handler. */
  operationOf: OperationReader,
) => HostReceiptRef | null

/** Bind the run's `FindingSink`, fact log and secrets into the seam's direct host-receipt persistence port. */
export function bindHostReceiptPersistence(deps: {
  readonly sink: FindingSink
  readonly factLog: HostFactLog
  readonly secrets: readonly NamedSecret[]
}): (
  receipt: HostConfirmedProofReceipt,
  placeOf?: FindingPlaceReader,
  operationOf?: OperationReader,
) => HostReceiptRef | null {
  const kernel = createProveHostKernel()
  return (receipt, placeOf = NO_FINDING_PLACES, operationOf = UNDECLARED_OPERATIONS) =>
    persistHostConfirmedReceipt({ ...deps, kernel, placeOf, operationOf }, receipt)
}

/**
 * The receipt names an identity the prove host settles: a canonical route, or — outside the route table — an exact-id
 * kernel class (registered v8 family or terminal oracle spec) persisted under itself. Aliases and unknown ids fail closed.
 */
export function isHostSettledIdentity(
  kernel: BoundKernel,
  r: Pick<HostConfirmedProofReceipt, 'oracle' | 'vulnClass'>,
): boolean {
  const route = resolveOracleRoute(r.oracle)
  if (route) return route.canonical === r.oracle
  if (r.vulnClass !== r.oracle) return false
  const oracles = kernel.terminalOracles
  return (
    oracles.listRegisteredV8Families().some(f => f === r.oracle) ||
    oracles.resolveOracleSpec({ vulnClass: r.oracle }) !== null
  )
}

/**
 * The fact log proves the exchange carried zero credential: no actor / tenant / ambient auth, broker-signed wire
 * provenance present and credential-free, no credential placement, and no credential-bearing request header.
 * Missing wire provenance or a scrubbed request plane is ambiguity, never anonymity.
 */
function provesCredentialFree(fact: Readonly<HostExchangeFact>): boolean {
  const wire = fact.wireCredentialProvenance
  const placement = fact.credentialPlacement
  const wireFree =
    wire !== undefined &&
    !wire.authenticated &&
    !wire.authMutated &&
    wire.source === 'none' &&
    wire.personaHandle === null &&
    [wire.sources, wire.headerNames, wire.cookieNames, wire.callerAuthHeaderNames].every(
      names => names.length === 0,
    )
  const placementFree =
    placement === undefined ||
    ((placement.personaAuthKind ?? 'none') === 'none' &&
      !placement.capabilityAuthInjected &&
      !placement.authenticatingCookieName &&
      [placement.capabilityTargets, placement.wireAuthHeaders, placement.authSources].every(
        names => (names?.length ?? 0) === 0,
      ))
  return (
    wireFree &&
    placementFree &&
    fact.actor === null &&
    fact.actorTenant === null &&
    fact.ambientAuth === 'unknown' &&
    fact.requestPlaneVaultScrubbed !== true &&
    // systemic-7f3a7c1298: an unrecorded request header plane never proves a credential-free hop.
    fact.requestHeaders !== null &&
    !Object.keys(fact.requestHeaders).some(name => CREDENTIAL_HEADERS.has(name.toLowerCase()))
  )
}

/**
 * Host-resolved actor of the decisive probe (fact-log persona identity; never a worker claim): a resolved privilege
 * is `attested`, a provably credential-free exchange `anonymous`, anything else (or no exchange) `unattested`.
 */
function custodyActorOf(target: Readonly<HostExchangeFact> | undefined): KernelCustodyActor {
  if (!target) return { kind: 'unattested' }
  const privilege = target.actorPrivilege ?? target.actorRole
  if (privilege) return { kind: 'attested', privilege }
  return provesCredentialFree(target) ? { kind: 'anonymous' } : { kind: 'unattested' }
}

/** The resolved attribution of a receipt: the persisted finding's request target, actor and operation key. */
interface ResolvedReceiptTarget {
  readonly origin: string
  readonly pathAndQuery: string
  readonly method: string
  readonly actor: KernelCustodyActor
  /** Fact-log tenant of the host's decisive probe exchange; `null` for any other attribution (never a crossing). */
  readonly probeTenant: string | null
  readonly operationKey: string | undefined
}

/**
 * Resolve `r.target` against the run fact log. A `browser_exec` route attributes only to its executing page and an
 * executing page only to a `browser_exec` route (an HTTP hop is never the page that executed); a WebSocket endpoint
 * attributes only a `browser_cswsh` receipt; a decisive probe absent from the fact log, or an unattributed page or
 * socket, fails closed (`null`).
 */
function resolveReceiptTarget(
  r: HostConfirmedProofReceipt,
  factLog: HostFactLog,
  recorded: readonly Readonly<HostExchangeFact>[],
): ResolvedReceiptTarget | null {
  const browserExec = resolveOracleRoute(r.oracle)?.settlement === 'browser_exec'
  const ofExchange = (fact: Readonly<HostExchangeFact> | undefined, decisiveProbe: boolean) =>
    fact && !browserExec
      ? {
          origin: fact.origin,
          pathAndQuery: fact.pathAndQuery,
          method: fact.method,
          actor: custodyActorOf(fact),
          probeTenant: decisiveProbe ? fact.actorTenant : null,
          operationKey: fact.operation.operationKey,
        }
      : null
  const t = r.target
  switch (t.kind) {
    case 'probe_exchange':
    case 'sentinel_probe':
      return ofExchange(factLog.getExchange(t.exchangeId), true)
    case 'last_cited_exchange':
      return ofExchange(recorded.at(-1), false)
    case 'executing_page':
      // The executing page is a GET navigation; its actor is the planting write's (the cited exchange), if any.
      return browserExec
        ? {
            origin: t.page.origin,
            pathAndQuery: t.page.path,
            method: 'GET',
            actor: custodyActorOf(recorded.at(-1)),
            probeTenant: null,
            operationKey: undefined,
          }
        : null
    case 'websocket_endpoint':
      // The handshake is a GET. No recorded HTTP exchange is the socket's own hop, so no readback lends it an actor.
      return settlesOnWebSocket(r)
        ? {
            origin: t.endpoint.origin,
            pathAndQuery: t.endpoint.path,
            method: 'GET',
            actor: { kind: 'unattested' },
            probeTenant: null,
            operationKey: undefined,
          }
        : null
    case 'navigated_request':
      // Chromium chose which cookies rode, so no readback lends the request an actor.
      return settlesOnNavigatedRequest(r)
        ? {
            origin: t.target.origin,
            pathAndQuery: t.target.path,
            method: t.target.method,
            actor: { kind: 'unattested' },
            probeTenant: null,
            operationKey: mintOperationKey({
              method: t.target.method,
              endpoint: t.target.path,
              opId: t.target.protocolOp,
            }),
          }
        : null
    case 'unattributed':
      return null
    case 'chain_composite': {
      // A composite attributes to its last HTTP hop (a pivot: the planting write), whatever the route's surface.
      const last = t.chain.receipt.hops
        .filter(h => h.surface === 'http')
        .at(-1)
        ?.exchangeIds.at(-1)
      const fact = last === undefined ? undefined : factLog.getExchange(last)
      return fact
        ? {
            origin: fact.origin,
            pathAndQuery: fact.pathAndQuery,
            method: fact.method,
            actor: custodyActorOf(fact),
            probeTenant: null,
            operationKey: fact.operation.operationKey,
          }
        : null
    }
    default: {
      const unknown: never = t
      throw new Error(`Unknown host receipt target: ${JSON.stringify(unknown)}`)
    }
  }
}

/** Only these settle on a request Chromium sent: `browser_csrf`, and `browser_sso` on a page-minted callback. */
const settlesOnNavigatedRequest = (r: HostConfirmedProofReceipt): boolean => {
  const canonical = resolveOracleRoute(r.oracle)?.canonical
  return canonical === BROWSER_CSRF_ROUTE.route[0] || canonical === BROWSER_SSO_ROUTE.route[0]
}

/** Only `browser_cswsh` settles on a host-sealed WebSocket: its endpoint never attributes another oracle's receipt. */
const settlesOnWebSocket = (r: HostConfirmedProofReceipt): boolean => r.oracle === 'browser_cswsh'

/**
 * A receipt may cite no exchange only when its whole evidence is not an HTTP hop: a `browser_exec` route confirmed on its
 * host-attested executing page (a reflected / DOM execution plants no write), or `browser_cswsh` confirmed on its
 * host-sealed socket's frames (a disclosure round has no `observe` readback). Every other route or target confirmed over
 * exchanges and must cite at least one.
 */
function citesNoExchangeByConstruction(r: HostConfirmedProofReceipt): boolean {
  switch (r.target.kind) {
    case 'executing_page':
      return resolveOracleRoute(r.oracle)?.settlement === 'browser_exec'
    case 'websocket_endpoint':
      return settlesOnWebSocket(r)
    case 'probe_exchange':
    case 'sentinel_probe':
    case 'navigated_request':
    case 'last_cited_exchange':
    case 'unattributed':
    case 'chain_composite':
      return false
    default:
      return assertNever(r.target, 'host receipt target')
  }
}

/**
 * A composite target persists only as the kernel verdict it carries: kernel-confirmed, graded over that same verdict,
 * persisted under the kernel-verified terminal class, and citing every chain hop / ablation control exchange (each of
 * which the caller checks is recorded in the run fact log). Any other receipt is not a composite (vacuously true).
 */
function compositeIsBound(r: HostConfirmedProofReceipt, cited: ReadonlySet<string>): boolean {
  if (r.target.kind !== 'chain_composite') return true
  const { receipt, verification, grade } = r.target.chain
  const chainIds = [
    ...receipt.hops.flatMap(h => h.exchangeIds),
    ...receipt.terminalImpact.preChainControlExchangeIds,
  ]
  return (
    verification.confirmed === true &&
    grade.verification.confirmed === true &&
    verification.terminalVulnClass === receipt.terminalVulnClass &&
    grade.verification.terminalVulnClass === receipt.terminalVulnClass &&
    r.vulnClass === receipt.terminalVulnClass &&
    chainIds.length > 0 &&
    chainIds.every(id => cited.has(id))
  )
}

/**
 * The planting write of a stored `browser_exec` confirmation: an `executing_page` receipt's cited exchanges are only
 * the rounds' host-recorded planting writes (a reflected / DOM round cites none), so the latest recorded one (whose
 * actor the page attribution already carries) is the planting write. Read from the fact log, never a model-claimed URL.
 */
const plantingWriteOf = (
  r: HostConfirmedProofReceipt,
  recorded: readonly Readonly<HostExchangeFact>[],
): Readonly<HostExchangeFact> | null =>
  r.target.kind === 'executing_page' ? (recorded.at(-1) ?? null) : null

function plantingWriteAnchorOf(
  write: Readonly<HostExchangeFact>,
  secrets: readonly NamedSecret[],
): SecondaryEndpointAnchor {
  return {
    origin: write.origin,
    method: write.method.toUpperCase(),
    endpoint: redact(write.pathAndQuery, secrets),
    role: 'planting_write',
    exchangeId: write.exchangeId,
  }
}

/** The places of the functions that answered the finding's request and the write that stored its content, if certain. */
function codeLocationsOf(
  placeOf: FindingPlaceReader,
  target: ResolvedReceiptTarget,
  storing: Readonly<HostExchangeFact> | null,
): CodeLocation[] {
  const placed = (
    r: Pick<ResolvedReceiptTarget, 'origin' | 'method' | 'pathAndQuery' | 'operationKey'>,
  ): CodeLocation | null => {
    const opId = resolveConfirmedOpId({ endpoint: r.operationKey })
    const path = withOperationSuffix(r.pathAndQuery, opId)
    return placeOf({ origin: r.origin, method: r.method, path })
  }
  return findingPlacesOf({
    answering: placed(target),
    storing: storing && placed({ ...storing, operationKey: storing.operation.operationKey }),
  })
}

/**
 * The test for a planted path in the decisive probe's inputs. The probe must name its random directory exactly once across
 * the whole recorded request: a second copy anywhere (header, path segment, file name) leaves the input ambiguous.
 */
function sentinelTestOf(
  { directory, location }: PlantedSentinel,
  { pathAndQuery, requestHeaders, rawRequestBody }: Readonly<HostExchangeFact>,
): (value: string) => boolean {
  const sent = [pathAndQuery, ...Object.values(requestHeaders ?? {}), rawRequestBody ?? '']
  const copies = sent.reduce((n, text) => n + text.split(directory).length - 1, 0)
  const single = requestHeaders !== null && copies === 1
  return value => single && value.includes(location)
}

/**
 * The test for the host-made value an arm mutated its request with: a stamped arm's minted value, or the planted path of
 * a sentinel round's decisive probe. `null`: a baseline, a control or an unstamped hop.
 */
function mintedValueTestOf(
  target: HostReceiptTarget,
  fact: Readonly<HostExchangeFact>,
): ((value: string) => boolean) | null {
  if (target.kind === 'sentinel_probe' && fact.exchangeId === target.exchangeId)
    return sentinelTestOf(target.sentinel, fact)
  const { hostBooleanPair: pair, hostExpressionChallenge: expression } = fact
  if (pair && pair.arm !== 'baseline') return value => value === pair.mintedValue
  if (expression) return value => value.includes(expression.expressionSyntax)
  return null
}

/**
 * What the confirming rounds mutated, read from host facts only: the one request slot of the recorded wire that carries
 * the host-minted value of every stamped arm, or the planted path of a sentinel round's decisive probe, on the attributed
 * operation (never the `param` a script declared at mint time). An authorization route or a composite chain is a claim
 * about the operation. No such arm there (a second-order proof plants on another route), a slot the wire does not single
 * out, or arms on several slots is `unrecorded`.
 */
function mutationIdentityOf(
  r: HostConfirmedProofReceipt,
  target: ResolvedReceiptTarget,
  recorded: readonly Readonly<HostExchangeFact>[],
): MutationIdentity {
  if (r.target.kind === 'chain_composite') return { kind: 'whole_operation' }
  const route = resolveOracleRoute(r.oracle)
  if (route !== null && !routeSettlesNonAuthz(route)) return { kind: 'whole_operation' }
  const pathOf = (pathAndQuery: string) => pathAndQuery.split('?', 1)[0]
  const slots = new Set<string | null>()
  for (const f of recorded) {
    const carries = mintedValueTestOf(r.target, f)
    if (
      carries === null ||
      f.origin !== target.origin ||
      f.method !== target.method ||
      pathOf(f.pathAndQuery) !== pathOf(target.pathAndQuery)
    )
      continue
    const sent = {
      ...{ exchangeId: f.exchangeId, origin: f.origin, method: f.method },
      ...{ pathAndQuery: f.pathAndQuery, requestBody: f.rawRequestBody },
      requestHeaders: f.requestHeaders ?? {},
    }
    slots.add(carrierSlot(sent, carries))
  }
  const [slot] = slots
  if (slots.size !== 1 || !slot) return { kind: 'unrecorded' }
  const input = slot.startsWith('body:')
    ? ({ kind: 'param', name: slot.slice('body:'.length), location: 'body' } as const)
    : ({ kind: 'param', name: slot, location: 'query' } as const)
  return { kind: 'input', input }
}

/** {@link mutationIdentityOf} of a persisted receipt: what its finding row is keyed by. */
export function hostReceiptMutationOf(
  r: HostConfirmedProofReceipt,
  factLog: HostFactLog,
): MutationIdentity {
  const recorded = factLog.orderedExchanges([...new Set(r.exchangeIds)])
  const target = resolveReceiptTarget(r, factLog, recorded)
  return target === null ? { kind: 'unrecorded' } : mutationIdentityOf(r, target, recorded)
}

/** The HTTP method a finding on this wire verb names. A verb with no HTTP request behind it fails closed (`null`). */
const findingMethodOf = (wireVerb: string): HttpMethod | null =>
  httpMethods.find(m => m === requestMethodOf(wireVerb)) ?? null

/** The finding's title: a worker's own words, or `label` and the route, naming the handler the request chose either way. */
function titleOf(
  { hypothesis }: HostConfirmedProofReceipt,
  label: string,
  pathAndQuery: string,
  dispatch: string,
): string {
  const path = pathAndQuery.split('?', 1)[0]
  const own = hypothesis?.trim()
  if (!own) return `${label} ${path}${dispatch && `?${dispatch}`}`
  return dispatch === '' || own.includes(dispatch) ? own : `${own} (${path}?${dispatch})`
}

function persistHostConfirmedReceipt(
  deps: {
    readonly sink: FindingSink
    readonly factLog: HostFactLog
    readonly secrets: readonly NamedSecret[]
    readonly kernel: BoundKernel
    readonly placeOf: FindingPlaceReader
    readonly operationOf: OperationReader
  },
  r: HostConfirmedProofReceipt,
): CalibratedHostReceiptRef | null {
  if (!r.confirmed || !isHostSettledIdentity(deps.kernel, r)) return null
  const secrets = [...deps.secrets]
  // Every cited Round-1 / Round-2 exchange must be host-recorded: a forged or dropped id is never silently skipped.
  const citedIds = [...new Set(r.exchangeIds)]
  if (citedIds.some(id => !deps.factLog.getExchange(id))) return null
  if (citedIds.length === 0 && !citesNoExchangeByConstruction(r)) return null
  if (!compositeIsBound(r, new Set(citedIds))) return null
  const oobEventIds = [...new Set(r.oobEventIds)]
  if (oobEventIds.some(id => !deps.factLog.getOobEvent(id))) return null
  const recorded = deps.factLog.orderedExchanges(citedIds)
  const exchangeIds = recorded.map(f => f.exchangeId)
  const target = resolveReceiptTarget(r, deps.factLog, recorded)
  if (!target) return null
  const { origin, pathAndQuery } = target
  // The custody receipt (and the severity and tenancy read off it) keeps the recorded verb: a conversation is no safe read.
  const wireVerb = target.method.toUpperCase()
  const method = findingMethodOf(wireVerb)
  if (method === null) return null
  const route = resolveOracleRoute(r.oracle)
  const attribution = agentProofAttribution(r.vulnClass)
  const copy = settlementCopy(r)
  const reason = redact(`${copy.confirmedBy}: ${r.reasonCode}`, secrets)
  const mutation = mutationIdentityOf(r, target, recorded)
  const cited = recorded.map(f => ({
    ...{ origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery },
    ...{ headers: f.requestHeaders ?? {}, body: f.rawRequestBody ?? null },
  }))
  const dispatch = confirmedDispatchOf(target, cited, mutation, deps.operationOf)
  const title = redact(
    titleOf(r, `${attribution.label} on ${method}`, pathAndQuery, dispatch),
    secrets,
  )
  const receipt = kernelCustodyReceiptRow({
    vulnClass: r.vulnClass,
    target: { origin, method: wireVerb, pathAndQuery },
    exchangeIds,
    oobEventIds,
    actor: target.actor,
    tenancy: kernelCustodyTenancyOf({
      pairing: route === null ? null : confirmedPairingOf(route.spec),
      authzRoute: route !== null && !routeSettlesNonAuthz(route),
      actor: target.actor,
      method: wireVerb,
      probeTenant: target.probeTenant,
      citedTenants: recorded.map(f => f.actorTenant),
      servedTenants: recorded.filter(f => isHttp2xxStatus(f.status)).map(f => f.actorTenant),
    }),
    confirmed: r.confirmed,
    rule: `coding_prove:${r.oracle}`,
    reason,
    observed: r.reasonCode,
  })
  const severityInput = hostReceiptSeverityInputOf(r, method, receipt)
  const replaySpec = buildConfirmedProbeReplaySpec({
    origin,
    method,
    pathAndQuery,
    stepDescription: `${method} ${pathAndQuery} (${r.oracle})`,
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: calibratedConfirmedSeverity(severityInput),
    severityRationale: copy.rationale,
    impact: attribution.impact || reason,
    remediation: attribution.remediation,
    recheckInstructions: copy.recheck,
  })
  // Host-stamped operation identity (shared decoder): distinct operations on one multiplexed URL never collapse.
  const opId = resolveConfirmedOpId({ endpoint: target.operationKey })
  const chain = r.target.kind === 'chain_composite' ? r.target.chain : null
  const storing = plantingWriteOf(r, recorded)
  const plantingWrite = storing && plantingWriteAnchorOf(storing, secrets)
  const codeLocations = codeLocationsOf(deps.placeOf, target, storing)
  const ref = deps.sink.confirm({
    kind: 'kernel',
    ...(chain ? { composite: chain.grade } : {}),
    origin,
    method,
    path: pathAndQuery,
    ...(opId ? { opId } : {}),
    mutation,
    dispatch,
    vulnClass: r.vulnClass,
    sourceOrigins: [...new Set([origin, ...recorded.map(f => f.origin)])],
    receipt,
    artifact: {
      title: `coding prove host · ${r.oracle} · ${method} ${pathAndQuery}`,
      payload: {
        oracle: r.oracle,
        vulnClass: r.vulnClass,
        reasonCode: r.reasonCode,
        settlement: r.settlement,
        exchangeIds,
        oobEventIds,
        ...(chain
          ? { composite: { receipt: chain.receipt, verification: chain.verification } }
          : {}),
        ...(plantingWrite ? { plantingWrite } : {}),
      },
    },
    replaySpec,
    ...(r.parentReceiptIds?.length ? { parentReceiptIds: r.parentReceiptIds } : {}),
    finding: {
      title,
      status: 'confirmed',
      severity: replaySpec.severity,
      reason,
      remediation: replaySpec.remediation,
      impact: replaySpec.impact,
      recheck: replaySpec.recheckInstructions,
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: reason,
      exchangeIds,
      ...(plantingWrite ? { secondaryEndpoints: [plantingWrite] } : {}),
      ...(codeLocations.length > 0 ? { codeLocations } : {}),
    },
  })
  const calibration: HostReceiptCalibration = {
    severity: replaySpec.severity,
    cvssScore: confirmedCvssOf(severityInput)?.score ?? null,
    primitive: r.vulnClass,
  }
  return { ...ref, calibration }
}
