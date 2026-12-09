/**
 * Two-round isolated HTTP contract-verification host (`layer: verify`, rank 5).
 *
 * Executes supplied JS verification scripts in two isolated `node:vm` rounds with:
 *   - opaque host-substituted mint handles (`__KOVO_MINT_<hex>__`) swapped on egress;
 *   - per-(origin, routeFamily) read/write proof lease serialization;
 *   - mandatory anonymous controls and untouched confirmation-kernel settlement.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { type Context, createContext } from 'node:vm'
import type {
  ProofScriptErrorClass,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import {
  createKernel,
  type BoundKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
  type TenancyCanaryMode,
} from '../../kernel/index.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import type { ComputeExprVulnClass } from '../../kernel/oracles/compute-expr.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
import {
  booleanPairBaseValueRejection,
  mintHostBooleanPair,
  type BooleanPairStyle,
  type HostMintedBooleanPair,
} from '../../kernel/support/boolean-pair.ts'
import { normalizeRole, roleRank } from '../../oracle-invariants.ts'
import {
  defaultHostMintedOracle,
  HostMintedOracle,
  type ExpressionConstructFamily,
  type HostMintedBooleanPairChallenge,
  type HostMintedExpressionChallenge,
} from '../../proof-receipt.ts'
import {
  proveExchangeStamper,
  type ProveCustodyMint,
  type ProveExchangeStamper,
} from './prove-exchange-custody.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { findMarkerField } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises.ts'
import {
  ALLOWED_BOOLEAN_STYLES,
  ALLOWED_MINT_KINDS,
  DEFAULT_PROVE_DIALECTS_CATALOG,
  parseProveDialectsCatalog,
  PROVE_DIALECTS_SCHEMA,
  type ProveDialectEntry,
  type ProveDialectsCatalog,
  type ProveMintKind as CatalogProveMintKind,
} from './prove-dialects-catalog.ts'
import { RouteFamilyRwLock, routeFamilyKeyOf } from './route-family-lock.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import {
  attributeCanaryMints,
  bindMutationCanary,
  bindVictimCanary,
  hostMintLedgerOf,
  missingVictimCanaryDiagnostic,
  proveOperationKeyOf,
  observeVictimBaselineBinding,
  type ProveCanaryMint,
  selectOwnerReadbacks,
  selectSettlementProbe,
} from './prove-tenant-choreography.ts'
import {
  closeAndDrainScope,
  createRoundCallGate,
  effectiveRoundSignal,
  isProveTimeoutError,
  runDeferredCleanups,
  runHostSettlementPhase,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import {
  probeExchangeOf as probeExchange,
  rejectedProofOutcome,
  withTenantPersonaHint,
  roundRejection,
  type CodingProveRejection,
  type RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import { machineCode, settleTerminalOracle } from './prove-terminal-evidence.ts'
import { buildProveConsole, ProveConsoleBuffer } from './prove-console.ts'
import {
  compileProveScript,
  ExploreStateError,
  sandboxScopeMetadataOf,
  kovoHttpVerbs,
  lineSuffixOf,
  roundBrowserApi,
  roundStateApi,
  runExploreRound,
  scriptLineOf,
  type ExploreRoundIo,
  type ProveExploreInput,
  type ProveExploreOutcome,
} from './prove-explore.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import {
  describeRejection,
  openVmRejectionScope,
  type VmRejectionScope,
} from './vm-rejection-scope.ts'
import {
  CANONICAL_PROVE_ORACLES,
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import {
  buildProveSandboxGlobals,
  extractHandles,
  frameProveHttpResponse,
  KOVO_DEFER_USAGE,
  kovoMintUsage,
  normalizeBooleanOperandsMintOpts,
  normalizeProveByteHttpCall,
  normalizeProveHttpCall,
  parseStructuredProveResponse,
  ProveSandboxApiMisuseError,
  replaceHandlesRaw,
  substituteBodyHandles,
  substituteUrlHandles,
  recordProveNote,
  tryParseJson,
  type BooleanOperandFormat,
  type ProveHttpRequest,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import {
  mintBooleanOperands,
  swapHandleMap,
  type BooleanOperandsMintRecord,
} from './prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from './prove-query-diff-arms.ts'
import { buildProveResponseHelpers } from './prove-response-helpers.ts'
import {
  canaryMintFormatOf,
  shapeCanaryFormat,
  type ProveCanaryFormat,
} from './prove-mint-formats.ts'
import {
  queryRecordOf,
  toComputeExprExchange,
  toQueryDiffExchange,
  toRbacExchange,
  toTenancyExchange,
} from './prove-exchange-views.ts'
import {
  mapProveWireBodyText,
  proveWireBodyHandleCarrier,
  proveWireBodyOf,
  proveWireBodyRequestText,
  proveWireBodyTranscript,
  rememberProveWireBody,
  replayProveWireBody,
} from './prove-wire-body.ts'
import type { ExternalStaticTraversalWitness } from '../../boundary/external/index.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
  ProveWsRequestError,
  projectProveWebsocket,
  runProveTraversal,
  traversalPreGate,
  type CodingProveTraversalInput,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
} from './prove-ws-external.ts'

export const DEFAULT_PROVE_ROUND_TIMEOUT_MS = 30_000
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

export type ProveMintKind = CatalogProveMintKind | 'booleanOperands'
const PROVE_HOST_MINT_KINDS: ReadonlySet<string> = new Set([
  ...ALLOWED_MINT_KINDS,
  'booleanOperands',
])

export { RouteFamilyRwLock, routeFamilyKeyOf }
export { DEFAULT_PROVE_DIALECTS_CATALOG, parseProveDialectsCatalog, PROVE_DIALECTS_SCHEMA }
export type { CodingProveRejection, ProveDialectEntry, ProveDialectsCatalog }

export interface CodingProvePersonaInfo {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  readonly credentialFingerprint?: string | null
}

export interface CodingProveHostOptions {
  readonly runId: string
  readonly targetOrigin: string
  readonly allowedOrigins?: readonly string[]
  /**
   * Single-hop brokered send: MUST NOT follow redirects (each recorded exchange pairs one request with
   * its own response + exchange id). `signal` aborts the round's in-flight sends on script timeout. A transport that
   * carries `multipartParts` / `bodyBase64` as raw bytes declares `byteBodies: true`; otherwise binary bodies must be
   * valid UTF-8 text (anything else fails closed as `binary_body_requires_byte_transport`).
   */
  readonly send: ((
    persona: string,
    req: RuntimeHttpRequest,
    signal: AbortSignal,
    /** Per-exchange host custody stamper; a fact-log recording transport binds it to the recorded exchange id. */
    custody?: ProveExchangeStamper,
  ) => Promise<RuntimeHttpResponse>) & { readonly byteBodies?: boolean }
  /** Configured run personas; any other persona (except unauthenticated aliases) is refused. */
  readonly personas: readonly CodingProvePersonaInfo[]
  readonly factLog?: HostFactLog
  readonly recordedIds?: ReadonlySet<string>
  readonly getRoleDenialWitnesses?: (filter?: {
    readonly origin?: string
    readonly tenant?: string
    readonly memberCredKey?: string
  }) => readonly LiveDynamicDenialWitness[]
  readonly kernel?: BoundKernel
  readonly catalog?: ProveDialectsCatalog
  readonly defaultRoundTimeoutMs?: number
  readonly onCounter?: (name: string, delta?: number) => void
  /** Structured round rejection (codes + host exchange ids only) for the run's lead tap. */
  readonly onRejected?: (rejection: CodingProveRejection) => void
  /** Every settled proof-script verdict + its probe-tagged (else last) decisive host exchange id (coverage tap). */
  readonly onOutcome?: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  /** Brokered WebSocket port (runtime `sendWebsocket`); absent => `kovo.ws` fails closed. */
  readonly sendWebsocket?: CodingProveWsSend
  /** Round-end disposal of a round-isolated `session` jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`). */
  readonly endSession?: (session: string) => void
  /** The run's broker-proxied rendered browser (`kovo.browser`); absent => every `kovo.browser` call fails closed. */
  readonly browserPort?: ProveBrowserPort
}

interface MintEntry {
  readonly handle: string
  readonly kind:
    | ProveMintKind
    | 'mathBenign'
    | 'booleanBase'
    | 'booleanTrue'
    | 'booleanFalse'
    | 'booleanOperandA'
    | 'booleanOperandEqual'
    | 'booleanOperandUnequal'
  readonly plaintext: string
}

interface MathMintRecord {
  readonly id: string
  readonly exprHandle: string
  readonly benignHandle: string
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  readonly benignLiteral: string
  readonly openDelim: string
  readonly closeDelim: string
  readonly challenge: HostMintedExpressionChallenge
}

interface BooleanMintRecord {
  readonly challengeId: string
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
  readonly challenge: HostMintedBooleanPairChallenge
}

interface RoundState {
  /** `0` = explore round: isolated ephemeral mint oracle, zero custody stamps, per-hop route-family leases. */
  readonly round: 0 | 1 | 2
  readonly explore: boolean
  /** Proof rounds: the process host oracle `verifyFinding` checks; explore: a private, unverifiable instance. */
  readonly oracle: HostMintedOracle
  readonly mints: Map<string, MintEntry>
  readonly canaries: ProveCanaryMint[]
  readonly mathChallenges: MathMintRecord[]
  readonly booleanPairs: BooleanMintRecord[]
  readonly booleanOperands: BooleanOperandsMintRecord[]
  readonly exchanges: RecordedRoundExchange[]
  readonly deferred: Array<() => unknown>
  readonly traversals: ExternalStaticTraversalWitness[]
  seq: number
  /** Script signal: aborted on timeout or when the script phase ends; NEVER re-armed (host phases own theirs). */
  readonly signal: AbortSignal
  /** `kovo.note` diagnostics, surfaced on non-confirmed verdicts. */
  readonly notes: Map<string, ProveScriptNote>
  /** Buffered, bounded sandbox `console.*` output (never host stdout / stderr). */
  readonly console: ProveConsoleBuffer
  /** Round-isolated transport jar key: a round's `Set-Cookie` rides only that round's later sends. */
  readonly session: string
}

/**
 * A brokered-send refusal or failure, thrown INTO the script as a catchable error. `reasonCode` is structural:
 * host-detected refusals name themselves; a transport-raised error contributes its own string `code` when it has one.
 */
class ProveHttpTransportError extends Error {
  readonly reasonCode: string
  constructor(message: string, reasonCode: string) {
    super(message)
    this.name = 'ProveHttpTransportError'
    this.reasonCode = reasonCode
  }
}

function transportReasonCodeOf(err: unknown): string {
  const code =
    err !== null && typeof err === 'object' ? (err as { code?: unknown }).code : undefined
  return typeof code === 'string' && code.length > 0 ? code : 'transport_error'
}

/** Structured reason of a typed host error raised inside a round (`undefined` for plain script errors). */
function hostReasonCodeOf(err: unknown): string | undefined {
  if (err instanceof ProveHttpTransportError || err instanceof ProveSandboxApiMisuseError) {
    return err.reasonCode
  }
  if (err instanceof ProveWsRequestError) return `ws_${err.code}`
  if (err instanceof ExploreStateError) return err.reasonCode
  return undefined
}

const BOOLEAN_ARM_OF = {
  booleanBase: 'baseline',
  booleanTrue: 'true',
  booleanFalse: 'false',
} as const

/** The custody-bearing host mints (boolean arms, arithmetic challenges) a dispatched request carries. */
function custodyMintsOf(state: RoundState, handles: ReadonlySet<string>): ProveCustodyMint[] {
  const out: ProveCustodyMint[] = []
  for (const handle of handles) {
    const kind = state.mints.get(handle)?.kind
    if (kind === 'mathChallenge') {
      const mc = state.mathChallenges.find(m => m.exprHandle === handle)
      if (mc) out.push({ kind: 'expression', challenge: mc.challenge })
    } else if (kind === 'booleanBase' || kind === 'booleanTrue' || kind === 'booleanFalse') {
      const bp = state.booleanPairs.find(b =>
        [b.baseHandle, b.trueHandle, b.falseHandle].includes(handle),
      )
      if (bp) out.push({ kind: 'boolean', arm: BOOLEAN_ARM_OF[kind], challenge: bp.challenge })
    }
  }
  return out
}

/**
 * Protocol framing headers a host anonymous control replays (never credentials: persona auth is broker-injected
 * and every other header is dropped). Names are the HTTP / Server Action / tRPC / GraphQL wire-protocol headers.
 */
const PROTOCOL_CONTROL_HEADER_RE =
  /^(content-type|accept|next-action|next-router-state-tree|rsc|x-trpc-[a-z0-9-]+|trpc-accept|apollo-require-preflight|x-apollo-operation-name|graphql-[a-z0-9-]+)$/i

/** `body` with every host-minted plaintext (canaries, arms, challenges) replaced by an empty string. */
function blankMintedSecrets(
  body: string | undefined,
  state: RoundState,
  keep?: string,
): string | undefined {
  if (body === undefined) return undefined
  const secrets = [...state.mints.values()]
    .map(m => m.plaintext)
    .filter(p => p.length >= 4 && p !== keep)
  return secrets.reduce((out, secret) => out.split(secret).join(''), body)
}

function scrubMintedSecretsFromBody(body: unknown, state: RoundState): string {
  if (typeof body !== 'string') return ''
  let out = body
  for (const entry of state.mints.values()) {
    if (entry.plaintext.length >= 4 && out.includes(entry.plaintext)) {
      out = out.split(entry.plaintext).join(entry.handle)
    }
  }
  for (const mc of state.mathChallenges) {
    if (mc.expected.length >= 4 && out.includes(mc.expected)) {
      out = out.split(mc.expected).join(`[MINT_RESULT:${mc.id}]`)
    }
    if (out.includes(mc.expr)) {
      out = out.split(mc.expr).join(mc.exprHandle)
    }
  }
  return out
}

interface RoundExecutionResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  readonly errorLine?: number | undefined
}

export class CodingProveHost {
  private readonly runId: string
  private readonly targetOrigin: string
  private readonly allowedOrigins: ReadonlySet<string>
  private readonly sendFn: CodingProveHostOptions['send']
  private readonly browserPort: ProveBrowserPort | undefined
  private readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  private readonly factLog: HostFactLog | undefined
  private readonly recordedIds: ReadonlySet<string> | undefined
  private readonly getRoleDenialWitnesses: CodingProveHostOptions['getRoleDenialWitnesses']
  private readonly kernel: BoundKernel
  private readonly catalog: ProveDialectsCatalog
  private readonly defaultRoundTimeoutMs: number
  private readonly onCounter: ((name: string, delta?: number) => void) | undefined
  private readonly onRejected: CodingProveHostOptions['onRejected']
  private readonly onOutcome: CodingProveHostOptions['onOutcome']
  private readonly rwLock = new RouteFamilyRwLock()
  /** The process host oracle `verifyFinding` custody verifies against (never a private, unverifiable instance). */
  private readonly mintOracle = defaultHostMintedOracle
  private readonly wsSend: CodingProveWsSend | undefined
  private readonly wire: {
    readonly byteBodies: boolean
    readonly endSession: CodingProveHostOptions['endSession']
  }
  private sessionSeq = 0

  constructor(opts: CodingProveHostOptions) {
    this.runId = opts.runId
    this.targetOrigin = new URL(opts.targetOrigin).origin
    const allowedSet = new Set(
      (opts.allowedOrigins && opts.allowedOrigins.length > 0
        ? opts.allowedOrigins
        : [this.targetOrigin]
      ).map(o => new URL(o).origin),
    )
    allowedSet.add(this.targetOrigin)
    this.allowedOrigins = allowedSet
    this.sendFn = opts.send
    this.browserPort = opts.browserPort
    this.wire = { byteBodies: opts.send.byteBodies === true, endSession: opts.endSession }
    this.personaMap = new Map(opts.personas.map(p => [p.id, p]))
    this.factLog = opts.factLog
    this.recordedIds = opts.recordedIds
    this.getRoleDenialWitnesses = opts.getRoleDenialWitnesses
    this.kernel = opts.kernel ?? createKernel()
    this.catalog = opts.catalog ?? DEFAULT_PROVE_DIALECTS_CATALOG
    this.defaultRoundTimeoutMs = Math.max(
      DEFAULT_PROVE_ROUND_TIMEOUT_MS,
      opts.defaultRoundTimeoutMs ?? DEFAULT_PROVE_ROUND_TIMEOUT_MS,
    )
    this.onCounter = opts.onCounter
    this.onRejected = opts.onRejected
    this.onOutcome = opts.onOutcome
    this.wsSend = opts.sendWebsocket
  }

  /**
   * One brokered WebSocket / GraphQL-over-WS conversation (sandbox `kovo.ws`). Scope and same-origin
   * `Origin` are host-pinned; persona auth + credential scrubbing ride the runtime port; minted secrets
   * are substituted on egress and scrubbed on ingress.
   */
  private async runWebsocket(args: unknown[], state: RoundState): Promise<CodingProveWsOutcome> {
    this.onCounter?.('coding_prove.ws.calls')
    const resolve = (t: string): string => replaceHandlesRaw(t, state.mints)
    const input = normalizeProveWsCall(...args) // (persona, req) | ({ persona?, ... }); misuse fails closed
    // Same persona gate as `kovo.http`: unknown personas fail closed before any wire write.
    let persona: string
    try {
      persona = this.dispatchPersonaOf(input.persona ?? ANONYMOUS_PERSONA)
    } catch (err) {
      const code = hostReasonCodeOf(err) ?? 'unknown_persona'
      throw new ProveHttpTransportError(`kovo.ws: ${(err as Error).message}`, `ws_${code}`)
    }
    let req: ReturnType<typeof planProveWebsocket>
    try {
      if (!this.wsSend)
        throw new ProveWsRequestError('unavailable', 'kovo.ws: no brokered WebSocket port')
      req = planProveWebsocket(
        { ...input, persona },
        { targetOrigin: this.targetOrigin, allowedOrigins: this.allowedOrigins },
        resolve,
      )
    } catch (err) {
      if (err instanceof ProveWsRequestError) this.onCounter?.(`coding_prove.ws.${err.code}`)
      throw err
    }
    let res: Awaited<ReturnType<CodingProveWsSend>>
    try {
      res = await this.wsSend(req.persona ?? null, req)
    } catch (err) {
      // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
      const msg = err instanceof Error ? err.message : String(err)
      throw new ProveHttpTransportError(`kovo.ws: ${msg}`, `ws_${transportReasonCodeOf(err)}`)
    }
    this.recordWebsocketExchange(state, persona, input, req, res)
    return projectProveWebsocket(res, t => scrubMintedSecretsFromBody(t, state))
  }

  /** Record a `kovo.ws` conversation as a round exchange (`method: 'WS'`, upgrade status, frames, role tag). */
  private recordWebsocketExchange(
    state: RoundState,
    persona: string,
    input: CodingProveWsInput,
    req: Parameters<CodingProveWsSend>[1],
    res: Awaited<ReturnType<CodingProveWsSend>>,
  ): void {
    const frames = (dir: 'sent' | 'received') =>
      (res.frames ?? []).filter(f => f.direction === dir).map(f => f.data)
    const [sent, received] = [frames('sent').join('\n'), frames('received').join('\n')]
    const seq = ++state.seq
    const pInfo = this.personaInfoOf(persona)
    const url = new URL(req.pathAndQuery, req.origin)
    const upgradeHeaders = res.upgradeHeaders ?? {}
    state.exchanges.push({
      exchangeId: upgradeHeaders['x-kovo-exchange-id'] ?? `${this.runId}:r${state.round}:ws${seq}`,
      seq,
      origin: req.origin,
      method: 'WS',
      path: url.pathname,
      pathAndQuery: req.pathAndQuery,
      query: queryRecordOf(url),
      rawRequestUrl: input.url,
      rawRequestHeaders: {},
      rawRequestBody: sent || undefined,
      requestHeaders: {},
      requestBody: sent || undefined,
      requestJson: tryParseJson(sent),
      status: res.upgradeStatus ?? 0,
      responseHeaders: upgradeHeaders,
      responseBody: received,
      responseJson: tryParseJson(received),
      actorPersona: persona,
      actorTenant: pInfo.tenant,
      actorRole: pInfo.role,
      credentialFingerprint: this.credentialFingerprintOf(persona),
      ...(input.role ? { roleTag: input.role } : {}),
      usedHandles: [],
    })
  }

  /** Canonical routable oracles (`ORACLE_ROUTES`) plus registered kernel v8 families — every name routes. */
  listOracles(): readonly string[] {
    const v8 = [...this.kernel.terminalOracles.listRegisteredV8Families()].sort()
    return Object.freeze([...new Set([...CANONICAL_PROVE_ORACLES, ...v8])])
  }

  /** True when `runProofScript` can settle `oracle` (route table, v8 family, or a kernel single-hop spec). */
  /** The preflight routability decision for `oracle` (route table, registered v8 family, or kernel vulnClass). */
  routesOracle(oracle: string): boolean {
    return this.isRoutable(oracle, resolveOracleRoute(oracle))
  }

  private isRoutable(oracle: string, route: ProveOracleRoute | null): boolean {
    if (route) return true
    if (this.kernel.terminalOracles.listRegisteredV8Families().some(f => f === oracle)) return true
    return this.kernelVulnClassOf(oracle) !== null
  }

  private kernelVulnClassOf(oracle: string): string | null {
    const specs = this.kernel.terminalOracles
    return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null)
  }

  /**
   * Configured persona metadata. Unconfigured ids are never treated as authenticated: an unauthenticated
   * alias or unknown id classifies as unauthenticated with no tenant/role (no label inference).
   */
  /** The host's per-persona credential identity (configured, else run-scoped), shared by round + witness exchanges. */
  private credentialFingerprintOf(persona: string): string | null {
    const pInfo = this.personaInfoOf(persona)
    if (pInfo.credentialFingerprint) return pInfo.credentialFingerprint
    if (!pInfo.authenticated) return null
    return createHash('sha256').update(`${this.runId}:${persona}`).digest('hex').slice(0, 24)
  }

  private personaInfoOf(persona: string): CodingProvePersonaInfo {
    const known = this.personaMap.get(persona) ?? this.personaMap.get(canonicalPersonaId(persona))
    if (known) return known
    return { id: persona, tenant: null, role: null, authenticated: false }
  }

  /** Fail closed before dispatch: only configured personas or unauthenticated aliases go on the wire. */
  private dispatchPersonaOf(persona: string): string {
    if (this.personaMap.has(persona)) return persona
    const canonical = canonicalPersonaId(persona)
    if (canonical === ANONYMOUS_PERSONA || this.personaMap.has(canonical)) return canonical
    this.onCounter?.('coding_prove.unknown_persona_refused')
    const valid = [...new Set([...this.personaMap.keys(), ANONYMOUS_PERSONA])].sort()
    throw new ProveSandboxApiMisuseError(
      `unknown_persona: "${persona}" is not a configured run persona (valid: ${valid.join(', ')})`,
      `kovo.http(persona, req) with persona in [${valid.join(', ')}]`,
      'unknown_persona',
    )
  }

  private mintHandle(): string {
    return `__KOVO_MINT_${randomBytes(8).toString('hex')}__`
  }

  /** An empty `prefix` mints a 128-bit lowercase-hex secret laid out in `format` (default: the bare hex slug). */
  private mintUniqueSecret(
    prefix: string,
    usedPlaintexts: Set<string>,
    state: RoundState,
    format: ProveCanaryFormat = 'slug',
  ): string {
    if (state.explore && prefix) prefix = 'kovo_exp'
    const shape = (body: string): string =>
      prefix ? `${prefix}_${body}` : shapeCanaryFormat(format, body)
    for (let i = 0; i < 64; i += 1) {
      const candidate = shape(randomBytes(16).toString('hex'))
      if (!usedPlaintexts.has(candidate)) {
        usedPlaintexts.add(candidate)
        return candidate
      }
    }
    const fallback = shape(randomUUID().replace(/-/g, ''))
    usedPlaintexts.add(fallback)
    return fallback
  }

  private mintMathChallenge(
    state: RoundState,
    usedPlaintexts: Set<string>,
    opts: {
      openDelim?: string | undefined
      closeDelim?: string | undefined
      mode?: string | undefined
    } = {},
  ): MathMintRecord {
    const dialect = this.catalog.dialects.find(
      d => d.oracle === 'compute_expr' && (!opts.mode || d.mode === opts.mode),
    )
    const openDelim = opts.openDelim ?? dialect?.openDelim ?? '{{'
    const closeDelim = opts.closeDelim ?? dialect?.closeDelim ?? '}}'
    const family: ExpressionConstructFamily =
      opts.mode === 'cmdi' || opts.mode === 'ssti' ? opts.mode : 'expression'
    // The host oracle never repeats a recent product, so a fresh challenge needs no local retry loop.
    const challenge = state.oracle.mintExpressionChallenge(family, '*', { runId: this.runId })
    const [a, b, expected] = [challenge.operandA, challenge.operandB, challenge.expectedOutput]
    usedPlaintexts.add(expected)
    const expr = `${openDelim}${a}*${b}${closeDelim}`
    const benignLiteral = this.mintUniqueSecret('kovo_ctl', usedPlaintexts, state)
    const exprHandle = this.mintHandle()
    const benignHandle = this.mintHandle()
    state.mints.set(exprHandle, {
      handle: exprHandle,
      kind: 'mathChallenge',
      plaintext: expr,
    })
    state.mints.set(benignHandle, {
      handle: benignHandle,
      kind: 'mathBenign',
      plaintext: benignLiteral,
    })
    const rec: MathMintRecord = {
      id: `mc_${randomBytes(4).toString('hex')}`,
      exprHandle,
      benignHandle,
      expr,
      factors: [String(a), String(b)],
      expected,
      benignLiteral,
      openDelim,
      closeDelim,
      challenge,
    }
    state.mathChallenges.push(rec)
    return rec
  }

  private mintBooleanPairRecord(
    state: RoundState,
    usedPlaintexts: Set<string>,
    opts: {
      baseValue: string
      style?: BooleanPairStyle
      param?: string | null
    },
  ): BooleanMintRecord {
    const style: BooleanPairStyle = opts.style ?? 'numeric'
    const boundOracle = {
      mintBooleanPair: (
        baseValue: string,
        mintOpts?: { style?: BooleanPairStyle; param?: string | null },
      ) =>
        (challenge = state.oracle.mintBooleanPair(baseValue, {
          ...mintOpts,
          binding: { runId: this.runId },
        })),
    }
    let pair: HostMintedBooleanPair | null = null
    let challenge: HostMintedBooleanPairChallenge | null = null
    for (let i = 0; i < 16; i += 1) {
      const candidate = mintHostBooleanPair(opts.baseValue, {
        style,
        ...(opts.param !== undefined ? { param: opts.param } : {}),
        oracle: boundOracle,
      })
      if (!usedPlaintexts.has(candidate.trueValue) && !usedPlaintexts.has(candidate.falseValue)) {
        pair = candidate
        break
      }
      pair = candidate
    }
    if (!pair || !challenge) {
      throw new Error('CodingProveHost failed to mint host boolean pair')
    }
    usedPlaintexts.add(pair.trueValue)
    usedPlaintexts.add(pair.falseValue)
    const baseHandle = this.mintHandle()
    const trueHandle = this.mintHandle()
    const falseHandle = this.mintHandle()
    state.mints.set(baseHandle, {
      handle: baseHandle,
      kind: 'booleanBase',
      plaintext: pair.baseValue,
    })
    state.mints.set(trueHandle, {
      handle: trueHandle,
      kind: 'booleanTrue',
      plaintext: pair.trueValue,
    })
    state.mints.set(falseHandle, {
      handle: falseHandle,
      kind: 'booleanFalse',
      plaintext: pair.falseValue,
    })
    const rec: BooleanMintRecord = {
      challengeId: pair.challengeId,
      baseHandle,
      trueHandle,
      falseHandle,
      pair,
      challenge,
    }
    state.booleanPairs.push(rec)
    return rec
  }

  private mintBooleanOperandsRecord(
    state: RoundState,
    usedPlaintexts: Set<string>,
    format: BooleanOperandFormat,
  ): BooleanOperandsMintRecord {
    const rec = mintBooleanOperands(usedPlaintexts, format, () => this.mintHandle())
    state.mints.set(rec.aHandle, {
      handle: rec.aHandle,
      kind: 'booleanOperandA',
      plaintext: rec.aValue,
    })
    state.mints.set(rec.bEqualHandle, {
      handle: rec.bEqualHandle,
      kind: 'booleanOperandEqual',
      plaintext: rec.bEqualValue,
    })
    state.mints.set(rec.bUnequalHandle, {
      handle: rec.bUnequalHandle,
      kind: 'booleanOperandUnequal',
      plaintext: rec.bUnequalValue,
    })
    state.booleanOperands.push(rec)
    return rec
  }

  private async dispatchExchange(
    state: RoundState,
    requestedPersona: string,
    rawReq: ProveHttpRequest,
    followRedirects = false,
  ): Promise<RecordedRoundExchange> {
    if (followRedirects && !state.explore) {
      throw new ProveSandboxApiMisuseError(
        'kovo.http: followRedirects is explore-only; a proof exchange pairs one request with its own response',
        "kovo.http(persona, { url, method }) // follow a redirect with a second kovo.http on its 'location'",
      )
    }
    const persona = this.dispatchPersonaOf(requestedPersona)
    const signal = effectiveRoundSignal(state.signal)
    if (signal.aborted) {
      throw new ProveHttpTransportError(
        `round ${state.round} aborted: ${String(signal.reason)}`,
        'round_aborted',
      )
    }
    const method = (rawReq.method ?? 'GET').toUpperCase()
    const rawHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawReq.headers ?? {})) {
      rawHeaders[k] = String(v)
    }
    const wireBody = proveWireBodyOf(rawReq)
    let rawBody = wireBody ? proveWireBodyTranscript(wireBody) : rawReq.body
    if (rawBody === undefined && rawReq.json !== undefined) {
      rawBody = JSON.stringify(rawReq.json)
      const hasContentType = Object.keys(rawHeaders).some(k => k.toLowerCase() === 'content-type')
      if (!hasContentType) rawHeaders['content-type'] = 'application/json'
    }

    const usedHandles = new Set<string>([
      ...extractHandles(rawReq.url, state.mints),
      ...extractHandles(rawBody, state.mints),
      ...(wireBody ? extractHandles(proveWireBodyHandleCarrier(wireBody), state.mints) : []),
      ...Object.values(rawHeaders).flatMap(v => extractHandles(v, state.mints)),
    ])

    const resolvedHref = substituteUrlHandles(rawReq.url, this.targetOrigin, state.mints)
    const resolvedUrl = new URL(resolvedHref)
    if (!this.allowedOrigins.has(resolvedUrl.origin)) {
      throw new ProveHttpTransportError(
        `origin "${resolvedUrl.origin}" is outside allowedOrigins`,
        'off_scope_origin',
      )
    }
    const resolvedHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawHeaders)) {
      resolvedHeaders[k] = replaceHandlesRaw(v, state.mints)
    }
    const resolvedWireBody = wireBody
      ? mapProveWireBodyText(wireBody, t => replaceHandlesRaw(t, state.mints))
      : undefined
    const resolvedBody = resolvedWireBody
      ? proveWireBodyRequestText(resolvedWireBody)
      : substituteBodyHandles(rawBody, state.mints)
    // Explore: a per-hop route-family lease (read for safe verbs) yields to active `--prove` write leases without
    // serializing concurrent explore reads; proof rounds already hold their script-wide lease.
    const hopLease = state.explore
      ? await this.rwLock.acquire(
          routeFamilyKeyOf(resolvedUrl.origin, resolvedUrl.pathname),
          READ_METHODS.has(method) ? 'read' : 'write',
        )
      : undefined
    let res: RuntimeHttpResponse
    try {
      res = await this.sendFn(
        persona,
        {
          method,
          url: resolvedHref,
          headers: resolvedHeaders,
          ...(resolvedWireBody ?? {}),
          ...(!wireBody && resolvedBody !== undefined ? { body: resolvedBody } : {}),
          ...(rawReq.skipOrigin !== undefined ? { skipOrigin: rawReq.skipOrigin } : {}),
          ...(followRedirects ? { followRedirects } : {}),
          session: state.session,
        },
        signal,
        // Explore rounds carry zero custody: no stamp is ever minted on the process host oracle.
        state.explore
          ? undefined
          : proveExchangeStamper(
              this.mintOracle,
              custodyMintsOf(state, usedHandles),
              resolvedWireBody?.multipartParts,
            ),
      )
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      throw new ProveHttpTransportError(msg, transportReasonCodeOf(err))
    } finally {
      hopLease?.()
    }

    // 204 / HEAD / header-less transports: never let an absent body or header map crash the round.
    const resHeaders: Readonly<Record<string, string>> = res.headers ?? {}
    const resBody = typeof res.body === 'string' ? res.body : ''
    const seq = ++state.seq
    const exchangeId = resHeaders['x-kovo-exchange-id'] ?? `${this.runId}:r${state.round}:x${seq}`
    const pInfo = this.personaInfoOf(persona)
    const credFp = this.credentialFingerprintOf(persona)

    attributeCanaryMints(state.canaries, usedHandles, {
      ...pInfo,
      persona,
      exchangeId,
      seq,
      status: res.status,
      ...(rawReq.role ? { roleTag: rawReq.role } : {}),
    })

    const recorded: RecordedRoundExchange = {
      exchangeId,
      seq,
      origin: resolvedUrl.origin,
      method,
      path: resolvedUrl.pathname,
      pathAndQuery: `${resolvedUrl.pathname}${resolvedUrl.search}`,
      query: queryRecordOf(resolvedUrl),
      rawRequestUrl: rawReq.url,
      rawRequestHeaders: rawHeaders,
      rawRequestBody: rawBody,
      requestHeaders: resolvedHeaders,
      requestBody: resolvedBody,
      requestJson: tryParseJson(resolvedBody),
      status: res.status,
      responseHeaders: resHeaders,
      responseBody: resBody,
      responseJson: parseStructuredProveResponse(resBody, resHeaders),
      actorPersona: persona,
      actorTenant: pInfo.tenant,
      actorRole: pInfo.role,
      credentialFingerprint: credFp,
      ...(rawReq.role ? { roleTag: rawReq.role } : {}),
      usedHandles: [...usedHandles],
    }
    rememberProveWireBody(recorded, resolvedWireBody)
    state.exchanges.push(recorded)
    return recorded
  }

  private inferPathTemplate(
    input: ProofScriptInput,
    exchanges: readonly RecordedRoundExchange[],
  ): string | undefined {
    const raw =
      input.targetPath ??
      exchanges.find(e => e.roleTag === 'probe')?.path ??
      exchanges[exchanges.length - 1]?.path
    return raw ? normalizePathTemplate(raw) : undefined
  }

  private async ensureAnonControl(
    state: RoundState,
    probe: RecordedRoundExchange,
    methodOverride?: string,
    afterProbe = false,
    keepSecret?: string,
  ): Promise<void> {
    const targetMethod = (methodOverride ?? probe.method).toUpperCase()
    // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
    // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
    const targetOp = proveOperationKeyOf({ ...probe, method: targetMethod })
    // Read-mode tenancy judges only a post-probe same-object anon replay: a script's earlier anon call never counts.
    const hasSameOpAnon = state.exchanges.some(
      e =>
        e.actorPersona === 'anonymous' &&
        (!afterProbe || e.seq > probe.seq) &&
        e.method === targetMethod &&
        e.pathAndQuery === probe.pathAndQuery &&
        proveOperationKeyOf(e) === targetOp,
    )
    if (hasSameOpAnon) return
    // Protocol-faithful control: the probe's protocol framing headers and its body envelope with every host-minted
    // secret blanked (except `keepSecret`: the probe's own attacker mutation canary, which non-REST same-object
    // controls need byte-identical), so framework legitimacy checks (Server Action ids, RPC content types) still pass.
    const headers = Object.fromEntries(
      Object.entries(probe.requestHeaders).filter(([k]) => PROTOCOL_CONTROL_HEADER_RE.test(k)),
    )
    const body = READ_METHODS.has(targetMethod)
      ? undefined
      : blankMintedSecrets(probe.requestBody, state, keepSecret)
    try {
      await this.dispatchExchange(state, 'anonymous', {
        method: targetMethod,
        url: `${probe.origin}${probe.pathAndQuery}`,
        headers,
        ...(body !== undefined ? { body } : {}),
        role: 'anon',
      })
    } catch (err) {
      // Settlement still judges the missing control; the dropped wire write is counted, never silent.
      const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
      this.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
    }
  }

  private async settleTenancy(
    state: RoundState,
    input: ProofScriptInput,
  ): Promise<RoundExecutionResult> {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    const mode = (input.mode ?? 'read') as TenancyCanaryMode
    const victimMint = bindVictimCanary(state.canaries, state.exchanges)
    // No seed mint: bind a host-observed tenant-A object id tenant B later targeted (the kernel's baseline is read-only).
    const observed =
      victimMint || mode !== 'read' ? null : observeVictimBaselineBinding(state.exchanges)
    if (!victimMint && !observed) {
      const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges)
      return { confirmed: false, pathTemplate, failedStage: missing.reasonCode, ...missing }
    }
    const victimTenant = (victimMint ? victimMint.ownerTenant : observed?.ownerTenant) ?? null
    const victimSetup =
      observed?.anchor ?? state.exchanges.find(e => e.exchangeId === victimMint?.mintedInExchangeId)
    const crossTenant = (e: RecordedRoundExchange) =>
      victimTenant !== null && e.actorTenant !== null && e.actorTenant !== victimTenant
    const probe = selectSettlementProbe(
      state.exchanges,
      e => e.actorPersona !== 'anonymous' && crossTenant(e),
      crossTenant,
      observed?.probe,
    )
    if (!probe) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'missing_cross_tenant_probe',
        reasonCode: 'missing_cross_tenant_probe',
        hint: 'Execute a cross-tenant probe exchange using an attacker persona.',
      }
    }

    const mutationMint = bindMutationCanary(state.canaries, probe, victimTenant)

    await this.ensureAnonControl(state, probe, undefined, mode === 'read', mutationMint?.plaintext)

    const { beforeRead, afterRead } = selectOwnerReadbacks(state.exchanges, probe, victimTenant)
    const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
    const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
    const controlExchanges = state.exchanges.filter(
      e =>
        e.roleTag === 'control' ||
        (e.actorPersona !== 'anonymous' &&
          e.actorTenant === victimTenant &&
          e.exchangeId !== victimSetup?.exchangeId),
    )

    const hostMintLedger = hostMintLedgerOf(state.canaries, observed)

    const verdict = this.kernel.evaluateTenancyCanary({
      mode,
      victimCanary: victimMint ? victimMint.plaintext : observed!.canary,
      ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
      hostMintLedger,
      ...(victimSetup ? { victimSetupExchange: toTenancyExchange(victimSetup) } : {}),
      ...(attackerBaseline
        ? { attackerBaselineExchange: toTenancyExchange(attackerBaseline) }
        : {}),
      ...(beforeRead ? { beforeReadExchange: toTenancyExchange(beforeRead) } : {}),
      probeExchange: toTenancyExchange(probe),
      ...(afterRead ? { afterReadExchange: toTenancyExchange(afterRead) } : {}),
      controlExchanges: controlExchanges.map(toTenancyExchange),
      anonExchanges: anonExchanges.map(toTenancyExchange),
      transcript: state.exchanges.map(toTenancyExchange),
    })

    const resolvedPath = normalizePathTemplate(probe.path)
    if (!verdict.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: machineCode('tenancy_canary_rejected', verdict.rejectedBy),
        reasonCode: machineCode('tenancy_canary_rejected', verdict.rejectedBy),
        hint: verdict.reason,
      }
    }
    return {
      confirmed: verdict.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: machineCode('kernel_confirmed', verdict.reason),
      receipt: {
        oracle: verdict.oracleId,
        mode: verdict.mode,
        operationKey: verdict.operationKey,
        evidence: verdict.evidence,
        exchangeIds: state.exchanges.map(e => e.exchangeId),
      },
    }
  }

  private async settleIntraTenantRbac(
    state: RoundState,
    input: ProofScriptInput,
  ): Promise<RoundExecutionResult> {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    const highRank = roleRank('admin') ?? 2
    const lowerRank = (e: RecordedRoundExchange) =>
      (roleRank(normalizeRole(e.actorRole ?? '')) ?? 0) < highRank
    const probe = selectSettlementProbe(
      state.exchanges,
      e => e.actorPersona !== 'anonymous' && lowerRank(e),
      lowerRank,
    )
    if (!probe) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'missing_member_probe',
        reasonCode: 'missing_member_probe',
        hint: 'Execute a lower-privilege member probe exchange inside the same tenant.',
      }
    }

    await this.ensureAnonControl(state, probe)

    const privControl =
      state.exchanges.find(e => e.roleTag === 'privilegedControl' || e.roleTag === 'control') ??
      state.exchanges.find(
        e =>
          e.actorPersona !== 'anonymous' &&
          e.actorTenant === probe.actorTenant &&
          (roleRank(normalizeRole(e.actorRole ?? '')) ?? -1) >= highRank &&
          e.exchangeId !== probe.exchangeId,
      )
    const beforeRead = state.exchanges.find(e => e.roleTag === 'beforeRead')
    const afterRead = state.exchanges.find(e => e.roleTag === 'afterRead')
    const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
    const controlExchanges = state.exchanges.filter(
      e => e.roleTag === 'control' || e.exchangeId === privControl?.exchangeId,
    )

    let premise: IntraTenantRolePremise | null =
      (input.rolePremise as IntraTenantRolePremise | null | undefined) ?? null
    const extraTranscript: IntraTenantRbacExchange[] = []

    if (!premise && this.getRoleDenialWitnesses && probe.actorTenant) {
      const witnesses = this.getRoleDenialWitnesses({
        origin: probe.origin,
        tenant: probe.actorTenant,
      })
      const probeReq = decodeProtocolRequest({
        origin: probe.origin,
        method: probe.method,
        path: probe.path,
        query: probe.query,
        headers: probe.requestHeaders,
        body: probe.requestJson ?? probe.requestBody,
      })
      const resolved = resolveLiveDynamicRolePremise({
        probe: toRbacExchange(probe),
        probeReq,
        allExchanges: state.exchanges.map(ex => toRbacExchange(ex)),
        witnesses,
        roleOf: p => {
          if (!p) return undefined
          const info = this.personaInfoOf(p)
          return {
            role: info.role,
            roleRank: roleRank(normalizeRole(info.role ?? '')) ?? 0,
            tenant: info.tenant,
          }
        },
        probeRank: roleRank(normalizeRole(probe.actorRole ?? '')) ?? 0,
        tenant: probe.actorTenant,
      })
      if (resolved) {
        premise = resolved.premise
        // Witnesses are host-recorded BEFORE this round: seqs 0..k-1, the round's own exchanges shift past them.
        for (const [i, inj] of resolved.injectedExchanges.entries()) {
          const pInfo = this.personaInfoOf(inj.persona ?? 'anonymous')
          extraTranscript.push({
            exchangeId: inj.exchangeId,
            seq: i,
            origin: inj.origin,
            method: inj.method,
            path: inj.pathAndQuery.split('?')[0] ?? inj.pathAndQuery,
            ...(inj.requestHeaders ? { requestHeaders: inj.requestHeaders } : {}),
            ...(inj.requestBody !== undefined ? { requestBody: inj.requestBody } : {}),
            status: inj.status,
            ...(inj.responseHeaders ? { responseHeaders: inj.responseHeaders } : {}),
            ...(inj.responseBody !== undefined ? { responseBody: inj.responseBody } : {}),
            responseJson: inj.responseJson ?? tryParseJson(inj.responseBody),
            actorPersona: inj.persona ?? null,
            actorTenant: pInfo.tenant,
            actorRole: pInfo.role,
            credentialFingerprint: inj.persona ? this.credentialFingerprintOf(inj.persona) : null,
          })
        }
      }
    }

    const mutationMint = state.canaries.find(c => c.kind === 'mutationCanary')
    const toKernel = (ex: RecordedRoundExchange) => toRbacExchange(ex, extraTranscript.length)
    // The field the host-recorded afterRead carries the minted marker in (never a script-supplied name).
    const readbackField =
      mutationMint && afterRead
        ? findMarkerField(afterRead.responseJson, beforeRead?.responseJson, mutationMint.plaintext)
        : null
    const rbacInput: IntraTenantRbacInput = {
      probeExchange: toKernel(probe),
      premise,
      ...(privControl ? { privilegedControlExchange: toKernel(privControl) } : {}),
      ...(beforeRead ? { beforeReadExchange: toKernel(beforeRead) } : {}),
      ...(afterRead ? { afterReadExchange: toKernel(afterRead) } : {}),
      controlExchanges: controlExchanges.map(toKernel),
      anonExchanges: anonExchanges.map(toKernel),
      transcript: [...extraTranscript, ...state.exchanges.map(toKernel)],
      ...(probe.actorTenant ? { targetTenant: probe.actorTenant } : {}),
      ...(mutationMint ? { readbackMarker: mutationMint.plaintext } : {}),
      ...(readbackField ? { readbackField } : {}),
    }
    const verdict = this.kernel.evaluateIntraTenantRbac(rbacInput)
    const resolvedPath = normalizePathTemplate(probe.path)
    if (!verdict.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy),
        reasonCode: machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy),
        hint: verdict.reason,
      }
    }
    return {
      confirmed: verdict.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: machineCode('kernel_confirmed', verdict.reason),
      receipt: {
        oracle: verdict.oracleId,
        operationKey: verdict.operationKey,
        evidence: verdict.evidence,
        exchangeIds: state.exchanges.map(e => e.exchangeId),
      },
    }
  }

  private async settleComputeExpr(
    state: RoundState,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
  ): Promise<RoundExecutionResult> {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    const vulnClass: ComputeExprVulnClass =
      input.mode === 'cmdi' || input.mode === 'code_eval' || input.mode === 'ssti'
        ? input.mode
        : input.oracle === 'cmdi' || input.oracle === 'code_eval' || input.oracle === 'ssti'
          ? input.oracle
          : 'ssti'

    const usedChallenges = state.mathChallenges
      .map(mc => ({
        mc,
        ex: state.exchanges.find(e => e.usedHandles.includes(mc.exprHandle)),
        benignEx: state.exchanges.find(e => e.usedHandles.includes(mc.benignHandle)),
      }))
      .filter(
        (
          row,
        ): row is {
          mc: MathMintRecord
          ex: RecordedRoundExchange
          benignEx: RecordedRoundExchange | undefined
        } => row.ex !== undefined,
      )

    if (usedChallenges.length === 0) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'missing_host_math_challenge',
        reasonCode: 'missing_host_math_challenge',
        hint: 'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.',
      }
    }

    const first = usedChallenges[0]!
    const benignEx = first.benignEx
    if (!benignEx) {
      return {
        confirmed: false,
        pathTemplate: normalizePathTemplate(first.ex.path),
        failedStage: 'missing_benign_control',
        reasonCode: 'missing_benign_control',
        hint: 'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression.',
      }
    }

    let secondMc: MathMintRecord
    let secondEx: RecordedRoundExchange
    if (usedChallenges.length >= 2) {
      secondMc = usedChallenges[1]!.mc
      secondEx = usedChallenges[1]!.ex
    } else {
      secondMc = this.mintMathChallenge(state, usedPlaintexts, {
        openDelim: first.mc.openDelim,
        closeDelim: first.mc.closeDelim,
        mode: vulnClass,
      })
      const swapHandle = (text: string | undefined): string | undefined =>
        text === undefined ? undefined : text.split(first.mc.exprHandle).join(secondMc.exprHandle)
      const swappedHeaders: Record<string, string> = {}
      for (const [k, v] of Object.entries(first.ex.rawRequestHeaders)) {
        swappedHeaders[k] = swapHandle(v) ?? v
      }
      secondEx = await this.dispatchExchange(state, first.ex.actorPersona, {
        method: first.ex.method,
        url: swapHandle(first.ex.rawRequestUrl) ?? first.ex.rawRequestUrl,
        headers: swappedHeaders,
        body: swapHandle(first.ex.rawRequestBody),
        ...replayProveWireBody(first.ex, t => swapHandle(t)!),
      })
    }

    const out: NonAuthzCustodyOutcome = dispatchNonAuthzCustody({
      family: 'compute_expr',
      input: {
        vulnClass,
        benignControl: {
          literal: first.mc.benignLiteral,
          exchange: toComputeExprExchange(benignEx),
        },
        challengeA: {
          expr: first.mc.expr,
          factors: first.mc.factors,
          expected: first.mc.expected,
          exchange: toComputeExprExchange(first.ex),
        },
        challengeB: {
          expr: secondMc.expr,
          factors: secondMc.factors,
          expected: secondMc.expected,
          exchange: toComputeExprExchange(secondEx),
        },
      },
    })

    const resolvedPath = normalizePathTemplate(first.ex.path)
    if (!out.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: machineCode('custody_oracle_rejected', out.reasonCode),
        reasonCode: machineCode('custody_oracle_rejected', out.reasonCode),
        hint: out.reason,
      }
    }
    return {
      confirmed: out.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: machineCode('kernel_confirmed', out.reasonCode),
      receipt: {
        oracle: out.oracle,
        vulnClass,
        witnessId: out.witnessId,
        exchangeIds: [benignEx.exchangeId, first.ex.exchangeId, secondEx.exchangeId],
      },
    }
  }

  private async settleQueryDifferential(
    state: RoundState,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
  ): Promise<RoundExecutionResult> {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    const vulnClass: QueryDiffVulnClass =
      input.mode === 'sqli_error' || input.mode === 'nosqli' || input.mode === 'sqli_boolean'
        ? input.mode
        : input.oracle === 'sqli_error' ||
            input.oracle === 'nosqli' ||
            input.oracle === 'sqli_boolean'
          ? input.oracle
          : 'sqli_boolean'

    const resolved = resolveQueryDifferentialArms(
      state.booleanPairs,
      state.booleanOperands,
      state.exchanges,
      this.targetOrigin,
      this.onCounter,
    )
    if (!resolved.ok) {
      return {
        confirmed: false,
        pathTemplate: resolved.path ? normalizePathTemplate(resolved.path) : pathTemplate,
        failedStage: resolved.failedStage,
        reasonCode: resolved.reasonCode,
        hint: resolved.hint,
      }
    }
    const { baselineEx, trueEx, falseEx } = resolved
    const replayArm = (
      src: RecordedRoundExchange,
      swaps: readonly (readonly [string, string])[] = [],
    ): Promise<RecordedRoundExchange> =>
      this.dispatchExchange(state, src.actorPersona, {
        method: src.method,
        url: swapHandleMap(src.rawRequestUrl, swaps) ?? src.rawRequestUrl,
        headers: Object.fromEntries(
          Object.entries(src.rawRequestHeaders).map(([k, v]) => [k, swapHandleMap(v, swaps) ?? v]),
        ),
        body: swapHandleMap(src.rawRequestBody, swaps),
        ...replayProveWireBody(src, t => swapHandleMap(t, swaps)!),
      })
    let pair2TrueEx = resolved.pair2TrueEx
    let pair2FalseEx = resolved.pair2FalseEx
    if (!pair2TrueEx || !pair2FalseEx) {
      if (resolved.freshOperandReplay) {
        const prev = resolved.freshOperandReplay
        const fresh = this.mintBooleanOperandsRecord(state, usedPlaintexts, prev.format)
        pair2TrueEx = await replayArm(trueEx, [
          [prev.aHandle, fresh.aHandle],
          [prev.bEqualHandle, fresh.bEqualHandle],
        ])
        pair2FalseEx = await replayArm(falseEx, [
          [prev.aHandle, fresh.aHandle],
          [prev.bUnequalHandle, fresh.bUnequalHandle],
        ])
      } else {
        ;[pair2TrueEx, pair2FalseEx] = [await replayArm(trueEx), await replayArm(falseEx)]
      }
    }

    const out = dispatchNonAuthzCustody({
      family: 'query_differential',
      input: {
        vulnClass,
        baseline: toQueryDiffExchange(baselineEx),
        pair1: { trueStep: toQueryDiffExchange(trueEx), falseStep: toQueryDiffExchange(falseEx) },
        pair2: {
          trueStep: toQueryDiffExchange(pair2TrueEx),
          falseStep: toQueryDiffExchange(pair2FalseEx),
        },
      },
    })
    const resolvedPath = normalizePathTemplate(trueEx.path)
    if (!out.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: machineCode('custody_oracle_rejected', out.reasonCode),
        reasonCode: machineCode('custody_oracle_rejected', out.reasonCode),
        hint: out.reason,
      }
    }
    return {
      confirmed: out.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: machineCode('kernel_confirmed', out.reasonCode),
      receipt: {
        oracle: out.oracle,
        vulnClass,
        witnessId: out.witnessId,
        exchangeIds: [
          baselineEx.exchangeId,
          trueEx.exchangeId,
          falseEx.exchangeId,
          pair2TrueEx.exchangeId,
          pair2FalseEx.exchangeId,
        ],
      },
    }
  }

  private settleTerminalFallback(state: RoundState, input: ProofScriptInput): RoundExecutionResult {
    const deps = {
      kernel: this.kernel,
      factLog: this.factLog,
      recordedIds: this.recordedIds,
      runId: this.runId,
      kernelVulnClassOf: (oracle: string) => this.kernelVulnClassOf(oracle),
    }
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    return settleTerminalOracle(deps, input, state.exchanges, pathTemplate)
  }

  /**
   * One round's isolated sandbox (fresh state, `kovo.*` API, buffered `console`, VM realm, rejection scope, call
   * gate). Shared by proof rounds and explore rounds so both run under exactly the same capabilities and bounds;
   * explore `io` binds `kovo.state` (with a scratch dir), proof rounds a refusing one (`state_unavailable_in_prove`).
   */
  private openRoundSandbox(
    round: 0 | 1 | 2,
    input: Pick<ProofScriptInput, 'args' | 'mode'>,
    usedPlaintexts: Set<string>,
    notes: Map<string, ProveScriptNote>,
    exchanges: RecordedRoundExchange[],
    io: ExploreRoundIo = {},
  ): {
    readonly state: RoundState
    readonly roundAbort: AbortController
    readonly vmContext: Context
    readonly scope: VmRejectionScope
  } {
    const roundAbort = new AbortController()
    const state: RoundState = {
      round,
      explore: round === 0,
      // Explore never touches the process oracle: a private instance `verifyFinding` cannot verify against.
      oracle: round === 0 ? new HostMintedOracle() : this.mintOracle,
      mints: new Map(),
      canaries: [],
      mathChallenges: [],
      booleanPairs: [],
      booleanOperands: [],
      exchanges,
      deferred: [],
      traversals: [],
      seq: 0,
      signal: roundAbort.signal,
      notes,
      console: new ProveConsoleBuffer(t => scrubMintedSecretsFromBody(t, state), this.onCounter),
      session: `${round === 0 ? 'explore' : `r${round}`}:${++this.sessionSeq}`,
    }

    const normalize = this.wire.byteBodies ? normalizeProveByteHttpCall : normalizeProveHttpCall
    const http = (...args: unknown[]) =>
      callGate(async () => {
        const call = normalize(...args)
        const recorded = await this.dispatchExchange(
          state,
          call.persona,
          call.req,
          call.followRedirects,
        )
        // The scrubbed frozen frame, viewed through the polyglot response helpers (`ok`, `header()`, `cookies`, ...).
        const scrub = (t: unknown) => scrubMintedSecretsFromBody(t, state)
        return buildProveResponseHelpers(
          frameProveHttpResponse(recorded, scrub(recorded.responseBody), scrub),
        )
      })
    const kovoApi = Object.freeze({
      round,
      args: Object.freeze({ ...(input.args ?? {}) }),
      ...sandboxScopeMetadataOf(this.targetOrigin, this.allowedOrigins, this.personaMap.values()),
      http,
      ...kovoHttpVerbs(http),
      mint: (kind: ProveMintKind, mintOpts?: Record<string, unknown>) => {
        if (!PROVE_HOST_MINT_KINDS.has(kind)) {
          throw new ProveSandboxApiMisuseError(
            `kovo.mint: unsupported mint kind "${String(kind)}"`,
            kovoMintUsage(PROVE_HOST_MINT_KINDS),
          )
        }
        if (kind === 'booleanOperands') {
          const rec = this.mintBooleanOperandsRecord(
            state,
            usedPlaintexts,
            normalizeBooleanOperandsMintOpts(mintOpts).format,
          )
          return Object.freeze({
            challengeId: rec.challengeId,
            a: rec.aHandle,
            bEqual: rec.bEqualHandle,
            bUnequal: rec.bUnequalHandle,
          })
        }
        if (kind === 'victimCanary' || kind === 'mutationCanary') {
          // Formatted mints are self-substituting (handle === plaintext) so strict fields take them verbatim.
          const format = canaryMintFormatOf(kind, mintOpts?.format, ALLOWED_MINT_KINDS)
          const plaintext = this.mintUniqueSecret(
            format ? '' : 'kovo_tc',
            usedPlaintexts,
            state,
            format,
          )
          const handle = format ? plaintext : this.mintHandle()
          state.mints.set(handle, { handle, kind, plaintext })
          state.canaries.push({ handle, kind, plaintext, ...(format ? { format } : {}) })
          return handle
        }
        if (kind === 'oobCanary' || kind === 'fsSentinel') {
          const prefix = kind === 'oobCanary' ? 'kovo_oob' : 'kovo_fs'
          const plaintext = this.mintUniqueSecret(prefix, usedPlaintexts, state)
          const handle = this.mintHandle()
          state.mints.set(handle, { handle, kind, plaintext })
          return handle
        }
        if (kind === 'mathChallenge') {
          const openDelim = typeof mintOpts?.openDelim === 'string' ? mintOpts.openDelim : undefined
          const closeDelim =
            typeof mintOpts?.closeDelim === 'string' ? mintOpts.closeDelim : undefined
          const mode = typeof mintOpts?.mode === 'string' ? mintOpts.mode : input.mode
          const rec = this.mintMathChallenge(state, usedPlaintexts, {
            openDelim,
            closeDelim,
            mode,
          })
          return Object.freeze({
            id: rec.id,
            expr: rec.exprHandle,
            benign: rec.benignHandle,
          })
        }
        const baseValue = typeof mintOpts?.baseValue === 'string' ? mintOpts.baseValue : ''
        const style =
          typeof mintOpts?.style === 'string' && ALLOWED_BOOLEAN_STYLES.has(mintOpts.style)
            ? (mintOpts.style as BooleanPairStyle)
            : 'numeric'
        const baseRejection = booleanPairBaseValueRejection(baseValue, style)
        if (baseRejection) {
          throw new ProveSandboxApiMisuseError(
            `kovo.mint("booleanPair"): baseValue rejected (${baseRejection}); pass the plain scalar data literal ` +
              `the parameter normally carries (a number or bare column identifier for style "numeric"), never a query-DSL filter clause`,
            'kovo.mint("booleanPair", { baseValue: "42", style: "numeric" | "single_quote" | "double_quote", param? })',
          )
        }
        const param = typeof mintOpts?.param === 'string' ? mintOpts.param : null
        const rec = this.mintBooleanPairRecord(state, usedPlaintexts, {
          baseValue,
          style,
          param,
        })
        return Object.freeze({
          challengeId: rec.challengeId,
          base: rec.baseHandle,
          trueArm: rec.trueHandle,
          falseArm: rec.falseHandle,
        })
      },
      ws: (...args: unknown[]) => callGate(() => this.runWebsocket(args, state)),
      externalTraversal: (req: CodingProveTraversalInput) =>
        callGate(async () => {
          const witness = await runProveTraversal(this.targetOrigin, req, async (origin, path) => {
            const ex = await this.dispatchExchange(state, 'anonymous', {
              url: `${origin}${path}`,
              role: 'anon',
            })
            return {
              status: ex.status,
              headers: ex.responseHeaders,
              body: ex.responseBody,
              receivedAt: Date.now(),
            }
          })
          state.traversals.push(witness)
          return Object.freeze({
            differentialHeld: witness.differentialHeld,
            rejections: [...witness.rejections],
          })
        }),
      defer: (fn: unknown) => {
        if (typeof fn !== 'function') {
          throw new ProveSandboxApiMisuseError('kovo.defer requires a function', KOVO_DEFER_USAGE)
        }
        state.deferred.push(fn as () => unknown)
      },
      note: (label: unknown, detail?: unknown) => recordProveNote(state.notes, label, detail),
      browser: roundBrowserApi(this.browserPort, op => callGate(op), io, {
        origin: this.targetOrigin,
        origins: this.allowedOrigins,
        personas: [...this.personaMap.keys()],
        signal: state.signal,
        emitCounter: (name, delta) => this.onCounter?.(name, delta),
      }),
      ...roundStateApi(round, io),
    })

    const sandbox = buildProveSandboxGlobals(kovoApi, buildProveConsole(state.console))

    const vmContext = createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
    })
    // Floating script rejections stay attributable to this round's realm and never crash the host.
    const scope = openVmRejectionScope(vmContext)
    // Every async kovo.* call: halted callers park (no wire, no microtask spin); settlements yield a macrotask.
    const callGate = createRoundCallGate({
      vmContext,
      scope,
      scriptSignal: state.signal,
      onCounter: this.onCounter,
    })
    return { state, roundAbort, vmContext, scope }
  }

  private async runIsolatedRound(
    round: 1 | 2,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
    timeoutMs: number,
    notes: Map<string, ProveScriptNote>,
    exchanges: RecordedRoundExchange[],
    consoleOut: { lines: readonly string[] },
  ): Promise<RoundExecutionResult> {
    const sandbox = this.openRoundSandbox(round, input, usedPlaintexts, notes, exchanges)
    const { state, roundAbort, vmContext, scope } = sandbox
    try {
      const scriptFailure = await this.runRoundScriptPhase(round, input, state, vmContext, scope, {
        roundAbort,
        timeoutMs,
      })
      // Halt the script before settling: any straggling continuation now parks, while host settlement
      // (anonymous controls, settlement replays) runs under its own phase signal.
      roundAbort.abort(new Error('verification script phase ended'))
      if (scriptFailure) return scriptFailure
      // Settle BEFORE `kovo.defer` cleanups so a deferred DELETE cannot launder publicness into a 404.
      return await runHostSettlementPhase(() => this.settleRound(state, input, usedPlaintexts))
    } finally {
      // Cleanups ALWAYS run (script error, timeout, settlement throw) under their own async-context signal.
      await runDeferredCleanups(state.deferred, timeoutMs, this.onCounter)
      // Nothing may still be on the wire when the caller releases the route-family write lease.
      await closeAndDrainScope(scope, timeoutMs, this.onCounter)
      this.wire.endSession?.(state.session)
      consoleOut.lines = state.console.snapshot()
    }
  }

  /** Run the round's script to completion; returns a rejecting result on script failure, else null. */
  private async runRoundScriptPhase(
    round: 1 | 2,
    input: ProofScriptInput,
    state: RoundState,
    vmContext: Context,
    scope: VmRejectionScope,
    opts: { readonly roundAbort: AbortController; readonly timeoutMs: number },
  ): Promise<RoundExecutionResult | null> {
    const { roundAbort, timeoutMs } = opts
    const filename = `kovo-prove-r${round}.js`
    try {
      const { script } = compileProveScript(input.script, filename, false)
      await runRoundScriptWithTimeout({
        round,
        timeoutMs,
        start: () => script.runInContext(vmContext, { timeout: timeoutMs }),
        scope,
        abort: roundAbort,
        onCounter: this.onCounter,
      })
      const floating = scope.unhandled()
      if (floating) {
        return {
          confirmed: false,
          pathTemplate: this.inferPathTemplate(input, state.exchanges),
          failedStage: 'script_execution',
          reasonCode: 'unhandled_script_rejection',
          errorClass: 'script_error',
          hint: `Unawaited promise rejected: ${describeRejection(floating.reason)}; await every kovo.* call`,
        }
      }
    } catch (err) {
      const pathTemplate = this.inferPathTemplate(input, state.exchanges)
      const msg = `${err instanceof Error ? err.message : String(err)}${lineSuffixOf(err, filename)}`
      if (isProveTimeoutError(err)) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'sandbox_timeout',
          reasonCode: 'sandbox_timeout',
          errorClass: 'sandbox_timeout',
          hint: msg,
        }
      }
      if (err instanceof ProveSandboxApiMisuseError) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'sandbox_api_misuse',
          reasonCode: 'sandbox_api_misuse',
          errorClass: 'script_error',
          hint: err.reasonCode === 'sandbox_api_misuse' ? msg : `${err.reasonCode}: ${msg}`,
          errorLine: scriptLineOf(err, filename),
        }
      }
      if (err instanceof ProveHttpTransportError) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'http_error',
          reasonCode: 'http_error',
          errorClass: 'http_error',
          hint: `${err.reasonCode}: ${msg}`,
        }
      }
      const code = err instanceof ExploreStateError ? err.reasonCode : 'script_error'
      return {
        confirmed: false,
        pathTemplate,
        failedStage: code,
        reasonCode: code,
        errorClass: 'script_error',
        hint: msg,
        errorLine: scriptLineOf(err, filename),
      }
    }
    return null
  }

  private async settleRound(
    state: RoundState,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
  ): Promise<RoundExecutionResult> {
    const gate = traversalPreGate(state.traversals)
    if (gate) {
      this.onCounter?.(`coding_prove.external.${gate.reasonCode}`)
      const pathTemplate = this.inferPathTemplate(input, state.exchanges)
      return { confirmed: false, pathTemplate, failedStage: 'external_pre_gate', ...gate }
    }
    // Settle strictly through the untouched confirmation kernel (script return value is ignored).
    switch (resolveOracleRoute(input.oracle)?.settlement) {
      case 'tenancy':
        return withTenantPersonaHint(
          await this.settleTenancy(state, input),
          state.exchanges,
          this.personaMap.values(),
          input.mode,
        )
      case 'intra_tenant_rbac':
        return this.settleIntraTenantRbac(state, input)
      case 'compute_expr':
        return this.settleComputeExpr(state, input, usedPlaintexts)
      case 'query_differential':
        return this.settleQueryDifferential(state, input, usedPlaintexts)
      default:
        return this.settleTerminalFallback(state, input)
    }
  }

  /** Validate args and routability BEFORE any round runs; apply the route's default `mode`. */
  private preflightProofScript(
    input: ProofScriptInput,
  ):
    | { readonly rejected: ProofScriptOutcome }
    | { readonly input: ProofScriptInput; readonly route: ProveOracleRoute | null } {
    const reject = (
      reasonCode: string,
      hint: string,
    ): { readonly rejected: ProofScriptOutcome } => ({
      rejected: {
        confirmed: false,
        oracle: typeof input?.oracle === 'string' ? input.oracle : String(input?.oracle),
        round: 1,
        failedStage: reasonCode,
        reasonCode,
        hint,
      },
    })
    if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
      return reject(
        'invalid_args',
        `oracle must be a non-empty string. ${oracleNotRoutableHint(input?.oracle)}`,
      )
    }
    if (typeof input.script !== 'string' || input.script.trim().length === 0) {
      return reject(
        'invalid_args',
        'script must be a non-empty string of async JS using kovo.http / kovo.mint / kovo.defer / kovo.note.',
      )
    }
    const route = resolveOracleRoute(input.oracle)
    if (!this.isRoutable(input.oracle, route)) {
      return reject('oracle_not_routable', oracleNotRoutableHint(input.oracle))
    }
    const mode = input.mode ?? route?.defaultMode
    return { input: mode === undefined ? input : { ...input, mode }, route }
  }

  private roundTimeoutOf(requested: number | undefined): number {
    return typeof requested === 'number' && Number.isFinite(requested) && requested > 0
      ? Math.floor(requested)
      : this.defaultRoundTimeoutMs
  }

  /**
   * Explore mode: ONE zero-custody sandbox round (`kovo.round === 0`) with the proof rounds' capabilities
   * (`kovo.http` / `ws` / `mint` / `defer` / `note`, buffered `console`) and timeout; `kovo.defer` cleanups always
   * run. Its mints come from a private ephemeral oracle (`kovo_exp_*`), no exchange is custody-stamped, and each hop
   * takes only its own route-family lease. It NEVER settles: no confirmation kernel, no finding.
   */
  async runExploreScript(input: ProveExploreInput): Promise<ProveExploreOutcome> {
    const args = input?.args ? { args: input.args } : {}
    let session: string | undefined
    // The round's jar key is released once the round has fully drained (cleanups included).
    return runExploreRound(
      input,
      io => {
        const [notes, exchanges] = [
          new Map<string, ProveScriptNote>(),
          [] as RecordedRoundExchange[],
        ]
        const { state, roundAbort, vmContext, scope } = this.openRoundSandbox(
          0,
          args,
          new Set(),
          notes,
          exchanges,
          io,
        )
        session = state.session
        return {
          vmContext,
          scope,
          roundAbort,
          deferred: state.deferred,
          notes,
          exchanges,
          consoleSnapshot: () => state.console.snapshot(),
          scrub: t => scrubMintedSecretsFromBody(t, state),
        }
      },
      {
        timeoutMs: this.roundTimeoutOf(input?.timeoutMs),
        onCounter: this.onCounter,
        reasonCodeOf: hostReasonCodeOf,
        errorClassOf: err =>
          err instanceof ProveHttpTransportError ? 'http_error' : 'script_error',
      },
    ).finally(() => session !== undefined && this.wire.endSession?.(session))
  }

  /**
   * Execute a verification script in two strictly isolated rounds.
   * Confirmed ONLY when BOTH Round 1 and Round 2 independently confirm via the confirmation kernel.
   */
  async runProofScript(rawInput: ProofScriptInput): Promise<ProofScriptOutcome> {
    const { outcome, probeExchangeId } = await this.runProofScriptDecisive(rawInput)
    this.onOutcome?.(outcome, probeExchangeId)
    return outcome
  }

  /** The verdict + decisive probe exchange WITHOUT the `onOutcome` tap (a re-settling caller taps its final verdict). */
  async runProofScriptDecisive(
    rawInput: ProofScriptInput,
  ): Promise<{ readonly outcome: ProofScriptOutcome; readonly probeExchangeId: string | null }> {
    const decisive: { probe: string | null } = { probe: null }
    const outcome = await this.settleProofScript(rawInput, decisive)
    return { outcome, probeExchangeId: decisive.probe }
  }

  private async settleProofScript(
    rawInput: ProofScriptInput,
    decisive: { probe: string | null },
  ): Promise<ProofScriptOutcome> {
    this.onCounter?.('coding_prove.calls')
    const preflight = this.preflightProofScript(rawInput)
    if ('rejected' in preflight) {
      this.onCounter?.(`coding_prove.rejected.${preflight.rejected.reasonCode}`)
      return preflight.rejected
    }
    const { input, route } = preflight
    const timeoutMs = this.roundTimeoutOf(input.timeoutMs)
    const isReadOnly = rawInput.mode === 'read' || route?.readOnly === true
    const lockKey = routeFamilyKeyOf(this.targetOrigin, input.targetPath ?? '/')
    const release = await this.rwLock.acquire(lockKey, isReadOnly ? 'read' : 'write')
    const usedPlaintexts = new Set<string>()
    const console1: { lines: readonly string[] } = { lines: [] }
    const console2: { lines: readonly string[] } = { lines: [] }
    try {
      const rejected = (
        round: 1 | 2,
        r: RoundExecutionResult,
        notes: Map<string, ProveScriptNote>,
        round2?: readonly RecordedRoundExchange[],
      ) => {
        const exchanges = round2 ?? ex1
        this.onCounter?.(`coding_prove.rejected.${r.reasonCode}`)
        decisive.probe = probeExchange(exchanges)?.exchangeId ?? null
        this.onRejected?.(roundRejection(input, round, r, exchanges))
        const consoles = { console1: console1.lines, console2: console2.lines }
        const ctx = { input, round, result: r, notes, round1: ex1, onCounter: this.onCounter }
        return rejectedProofOutcome({ ...ctx, ...consoles, ...(round2 ? { round2 } : {}) })
      }
      const [notes1, ex1] = [new Map<string, ProveScriptNote>(), [] as RecordedRoundExchange[]]
      const r1 = await this.runIsolatedRound(
        1,
        input,
        usedPlaintexts,
        timeoutMs,
        notes1,
        ex1,
        console1,
      )
      if (!r1.confirmed) return rejected(1, r1, notes1)

      const [notes2, ex2] = [new Map<string, ProveScriptNote>(), [] as RecordedRoundExchange[]]
      const r2 = await this.runIsolatedRound(
        2,
        input,
        usedPlaintexts,
        timeoutMs,
        notes2,
        ex2,
        console2,
      )
      if (!r2.confirmed) return rejected(2, r2, notes2, ex2)

      this.onCounter?.('coding_prove.confirmed')
      decisive.probe = probeExchange(ex2)?.exchangeId ?? null
      const resolvedPath = r2.pathTemplate ?? r1.pathTemplate
      const receiptExchangeIds = [r1.receipt, r2.receipt].flatMap(r => {
        const ids = r?.['exchangeIds']
        return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === 'string') : []
      })
      return {
        confirmed: r1.confirmed && r2.confirmed,
        oracle: input.oracle,
        round: 2,
        ...(resolvedPath !== undefined ? { pathTemplate: resolvedPath } : {}),
        reasonCode: r2.reasonCode,
        // Same id scheme as the adapter's exchange-evidence `prove` receipts: `<runId>:<exchangeIds>`.
        receiptId: `${this.runId}:${[...new Set(receiptExchangeIds)].join('+')}`,
        receipt: {
          round1: r1.receipt ?? null,
          round2: r2.receipt ?? null,
        },
      }
    } finally {
      release()
    }
  }
}

export function createCodingProveHost(opts: CodingProveHostOptions): CodingProveHost {
  return new CodingProveHost(opts)
}
