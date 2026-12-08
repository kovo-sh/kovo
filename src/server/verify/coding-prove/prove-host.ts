/**
 * Two-round isolated HTTP contract-verification host (`layer: verify`, rank 5).
 *
 * Executes supplied JS verification scripts in two isolated `node:vm` rounds with:
 *   - opaque host-substituted mint handles (`__KOVO_MINT_<hex>__`) swapped on egress;
 *   - per-(origin, routeFamily) read/write proof lease serialization;
 *   - mandatory anonymous controls and untouched confirmation-kernel settlement.
 */
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto'
import { createContext, Script } from 'node:vm'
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
  type HostCanaryMintRecord,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
  type TenancyCanaryExchange,
  type TenancyCanaryMode,
} from '../../kernel/index.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import type {
  ComputeExprExchange,
  ComputeExprVulnClass,
} from '../../kernel/oracles/compute-expr.ts'
import type {
  QueryDiffExchange,
  QueryDiffVulnClass,
} from '../../kernel/oracles/query-differential.ts'
import {
  mintHostBooleanPair,
  verifyBooleanArmBaseParity,
  type BooleanPairStyle,
  type HostMintedBooleanPair,
} from '../../kernel/support/boolean-pair.ts'
import { normalizeRole, resolvePersonaIdentity, roleRank } from '../../oracle-invariants.ts'
import { HostMintedOracle } from '../../proof-receipt.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises.ts'
import proveDialectsRaw from './prove-dialects.data.json' with { type: 'json' }
import type {
  ExternalCanaryRound,
  ExternalStaticTraversalWitness,
} from '../../boundary/external/index.ts'
import {
  planProveWebsocket,
  ProveExternalAdapters,
  ProveWsRequestError,
  projectProveWebsocket,
  type CodingProveExternalOobOptions,
  type CodingProveTraversalInput,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
} from './prove-ws-external.ts'

export const PROVE_DIALECTS_SCHEMA = 'kovo-prove-dialects/v1' as const
export const DEFAULT_PROVE_ROUND_TIMEOUT_MS = 30_000
const MINT_HANDLE_RE = /__KOVO_MINT_[a-f0-9]{16}__/g
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

export type ProveMintKind =
  | 'victimCanary'
  | 'mutationCanary'
  | 'mathChallenge'
  | 'booleanPair'
  | 'oobCanary'
  | 'fsSentinel'

const ALLOWED_MINT_KINDS: ReadonlySet<string> = new Set<ProveMintKind>([
  'victimCanary',
  'mutationCanary',
  'mathChallenge',
  'booleanPair',
  'oobCanary',
  'fsSentinel',
])

const ALLOWED_BOOLEAN_STYLES: ReadonlySet<string> = new Set<BooleanPairStyle>([
  'numeric',
  'single_quote',
  'double_quote',
])

const ALLOWED_CATALOG_KEYS: ReadonlySet<string> = new Set(['schema', 'dialects'])
const ALLOWED_DIALECT_KEYS: ReadonlySet<string> = new Set([
  'id',
  'oracle',
  'mode',
  'mintKinds',
  'requiresAnonControl',
  'openDelim',
  'closeDelim',
  'booleanStyle',
])

export interface ProveDialectEntry {
  readonly id: string
  readonly oracle: string
  readonly mode: string
  readonly mintKinds: readonly ProveMintKind[]
  readonly requiresAnonControl: boolean
  readonly openDelim?: string
  readonly closeDelim?: string
  readonly booleanStyle?: BooleanPairStyle
}

export interface ProveDialectsCatalog {
  readonly schema: typeof PROVE_DIALECTS_SCHEMA
  readonly dialects: readonly ProveDialectEntry[]
  readonly byId: ReadonlyMap<string, ProveDialectEntry>
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
}

function assertNonEmptyString(val: unknown, label: string): string {
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new TypeError(`prove-dialects: ${label} must be a non-empty string`)
  }
  return val
}

/** Fail-closed schema validator for `prove-dialects.data.json`. */
export function parseProveDialectsCatalog(raw: unknown): ProveDialectsCatalog {
  if (!isPlainRecord(raw)) {
    throw new TypeError('prove-dialects: root must be a plain object')
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_CATALOG_KEYS.has(key)) {
      throw new TypeError(`prove-dialects: unknown top-level key "${key}"`)
    }
  }
  if (raw.schema !== PROVE_DIALECTS_SCHEMA) {
    throw new TypeError(
      `prove-dialects: schema must equal "${PROVE_DIALECTS_SCHEMA}" (got ${String(raw.schema)})`,
    )
  }
  if (!Array.isArray(raw.dialects) || raw.dialects.length === 0) {
    throw new TypeError('prove-dialects: dialects must be a non-empty array')
  }
  const seen = new Set<string>()
  const entries: ProveDialectEntry[] = []
  const byId = new Map<string, ProveDialectEntry>()
  for (let i = 0; i < raw.dialects.length; i += 1) {
    const item = raw.dialects[i]
    if (!isPlainRecord(item)) {
      throw new TypeError(`prove-dialects: dialects[${i}] must be a plain object`)
    }
    for (const key of Object.keys(item)) {
      if (!ALLOWED_DIALECT_KEYS.has(key)) {
        throw new TypeError(`prove-dialects: dialects[${i}] has unknown key "${key}"`)
      }
    }
    const id = assertNonEmptyString(item.id, `dialects[${i}].id`)
    if (seen.has(id)) {
      throw new TypeError(`prove-dialects: duplicate dialect id "${id}"`)
    }
    seen.add(id)
    const oracle = assertNonEmptyString(item.oracle, `dialects[${i}].oracle`)
    const mode = assertNonEmptyString(item.mode, `dialects[${i}].mode`)
    if (!Array.isArray(item.mintKinds)) {
      throw new TypeError(`prove-dialects: dialects[${i}].mintKinds must be an array`)
    }
    const mintKinds: ProveMintKind[] = []
    for (const mk of item.mintKinds) {
      if (typeof mk !== 'string' || !ALLOWED_MINT_KINDS.has(mk)) {
        throw new TypeError(`prove-dialects: dialects[${i}] invalid mintKind "${String(mk)}"`)
      }
      mintKinds.push(mk as ProveMintKind)
    }
    if (typeof item.requiresAnonControl !== 'boolean') {
      throw new TypeError(`prove-dialects: dialects[${i}].requiresAnonControl must be a boolean`)
    }
    let openDelim: string | undefined
    let closeDelim: string | undefined
    if (item.openDelim !== undefined || item.closeDelim !== undefined) {
      openDelim = assertNonEmptyString(item.openDelim, `dialects[${i}].openDelim`)
      closeDelim = assertNonEmptyString(item.closeDelim, `dialects[${i}].closeDelim`)
    }
    let booleanStyle: BooleanPairStyle | undefined
    if (item.booleanStyle !== undefined) {
      if (typeof item.booleanStyle !== 'string' || !ALLOWED_BOOLEAN_STYLES.has(item.booleanStyle)) {
        throw new TypeError(
          `prove-dialects: dialects[${i}].booleanStyle invalid "${String(item.booleanStyle)}"`,
        )
      }
      booleanStyle = item.booleanStyle as BooleanPairStyle
    }
    const entry: ProveDialectEntry = Object.freeze({
      id,
      oracle,
      mode,
      mintKinds: Object.freeze(mintKinds),
      requiresAnonControl: item.requiresAnonControl,
      ...(openDelim !== undefined && closeDelim !== undefined ? { openDelim, closeDelim } : {}),
      ...(booleanStyle !== undefined ? { booleanStyle } : {}),
    })
    entries.push(entry)
    byId.set(id, entry)
  }
  return Object.freeze({
    schema: PROVE_DIALECTS_SCHEMA,
    dialects: Object.freeze(entries),
    byId,
  })
}

export const DEFAULT_PROVE_DIALECTS_CATALOG: ProveDialectsCatalog =
  parseProveDialectsCatalog(proveDialectsRaw)

/** Per-(origin, routeFamily) FIFO read/write proof lease. */
export class RouteFamilyRwLock {
  private readonly states = new Map<
    string,
    {
      readers: number
      writer: boolean
      queue: Array<{ mode: 'read' | 'write'; grant: () => void }>
    }
  >()

  async acquire(key: string, mode: 'read' | 'write'): Promise<() => void> {
    let state = this.states.get(key)
    if (!state) {
      state = { readers: 0, writer: false, queue: [] }
      this.states.set(key, state)
    }
    const canEnter =
      mode === 'read'
        ? !state.writer && state.queue.length === 0
        : !state.writer && state.readers === 0 && state.queue.length === 0
    if (!canEnter) {
      await new Promise<void>(resolve => {
        state!.queue.push({ mode, grant: resolve })
      })
    }
    if (mode === 'read') state.readers += 1
    else state.writer = true

    let released = false
    return () => {
      if (released) return
      released = true
      if (mode === 'read') state!.readers -= 1
      else state!.writer = false
      this.drain(key, state!)
    }
  }

  private drain(
    key: string,
    state: {
      readers: number
      writer: boolean
      queue: Array<{ mode: 'read' | 'write'; grant: () => void }>
    },
  ): void {
    if (state.writer) return
    while (state.queue.length > 0) {
      const next = state.queue[0]!
      if (next.mode === 'write') {
        if (state.readers > 0) return
        state.queue.shift()
        next.grant()
        return
      }
      state.queue.shift()
      next.grant()
    }
    if (state.readers === 0 && !state.writer && state.queue.length === 0) {
      this.states.delete(key)
    }
  }
}

export function routeFamilyKeyOf(origin: string, rawPath: string): string {
  const shape = normalizePathTemplate(rawPath)
  const parts = shape.split('/').filter(Boolean)
  const prefix = parts.length <= 2 ? shape : `/${parts[0]}/${parts[1]}`
  return `${origin.toLowerCase()}|${prefix}`
}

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
  readonly send: (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>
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
  /** Brokered WebSocket port (`probeWebsocket`); absent => `kovo.ws` / RPC `ws` fail closed. */
  readonly sendWebsocket?: CodingProveWsSend
  /** External signed OOB callback plane; when configured `oobCanary` mints ride it (fail-closed pre-gate). */
  readonly externalOob?: CodingProveExternalOobOptions
}

interface MintEntry {
  readonly handle: string
  readonly kind: ProveMintKind | 'mathBenign' | 'booleanBase' | 'booleanTrue' | 'booleanFalse'
  readonly plaintext: string
}

interface CanaryMintRecord {
  readonly handle: string
  readonly kind: 'victimCanary' | 'mutationCanary'
  readonly plaintext: string
  ownerPersona?: string
  ownerTenant?: string
  mintedInExchangeId?: string
  mintedSeq?: number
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
}

interface BooleanMintRecord {
  readonly challengeId: string
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
}

interface RecordedRoundExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathAndQuery: string
  readonly query: Readonly<Record<string, string>>
  readonly rawRequestUrl: string
  readonly rawRequestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly requestJson: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly responseJson: unknown
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint: string | null
  readonly roleTag?: string
  readonly usedHandles: readonly string[]
}

interface RoundState {
  readonly round: 1 | 2
  readonly mints: Map<string, MintEntry>
  readonly canaries: CanaryMintRecord[]
  readonly mathChallenges: MathMintRecord[]
  readonly booleanPairs: BooleanMintRecord[]
  readonly exchanges: RecordedRoundExchange[]
  readonly deferred: Array<() => unknown>
  readonly externalOob: ExternalCanaryRound[]
  readonly traversals: ExternalStaticTraversalWitness[]
  seq: number
}

class ProveHttpTransportError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProveHttpTransportError'
  }
}

class ProveSandboxTimeoutError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProveSandboxTimeoutError'
  }
}

function tryParseJson(text: string | undefined): unknown {
  if (!text) return undefined
  const trimmed = text.trim()
  if (trimmed.length === 0) return undefined
  const first = trimmed[0]
  if (first !== '{' && first !== '[' && first !== '"') return undefined
  try {
    return JSON.parse(trimmed) as unknown
  } catch {
    return undefined
  }
}

function extractHandles(text: string | undefined): string[] {
  if (!text) return []
  const matches = text.match(MINT_HANDLE_RE)
  return matches ? [...new Set(matches)] : []
}

function replaceHandlesRaw(text: string, mints: ReadonlyMap<string, MintEntry>): string {
  return text.replace(MINT_HANDLE_RE, token => mints.get(token)?.plaintext ?? token)
}

function replaceHandlesInJsonValue(val: unknown, mints: ReadonlyMap<string, MintEntry>): unknown {
  if (typeof val === 'string') return replaceHandlesRaw(val, mints)
  if (Array.isArray(val)) return val.map(v => replaceHandlesInJsonValue(v, mints))
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[replaceHandlesRaw(k, mints)] = replaceHandlesInJsonValue(v, mints)
    }
    return out
  }
  return val
}

function substituteUrlHandles(
  rawUrl: string,
  targetOrigin: string,
  mints: ReadonlyMap<string, MintEntry>,
): string {
  const parsed = new URL(rawUrl, targetOrigin)
  parsed.pathname = replaceHandlesRaw(parsed.pathname, mints)
  if (parsed.search.length > 0) {
    const nextParams = new URLSearchParams()
    for (const [k, v] of parsed.searchParams.entries()) {
      nextParams.append(replaceHandlesRaw(k, mints), replaceHandlesRaw(v, mints))
    }
    const qs = nextParams.toString()
    parsed.search = qs.length > 0 ? `?${qs}` : ''
  }
  return parsed.href
}

function substituteBodyHandles(
  rawBody: string | undefined,
  mints: ReadonlyMap<string, MintEntry>,
): string | undefined {
  if (rawBody === undefined) return undefined
  const parsed = tryParseJson(rawBody)
  if (parsed !== undefined) {
    return JSON.stringify(replaceHandlesInJsonValue(parsed, mints))
  }
  return replaceHandlesRaw(rawBody, mints)
}

function scrubMintedSecretsFromBody(body: string, state: RoundState): string {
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

function queryRecordOf(url: URL): Readonly<Record<string, string>> {
  const out: Record<string, string> = {}
  for (const [k, v] of url.searchParams.entries()) {
    out[k] = v
  }
  return out
}

function toTenancyExchange(ex: RecordedRoundExchange): TenancyCanaryExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestJson ?? ex.requestBody,
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    actorRole: ex.actorRole,
    credentialFingerprint: ex.credentialFingerprint,
  }
}

function toRbacExchange(ex: RecordedRoundExchange): IntraTenantRbacExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestJson ?? ex.requestBody,
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    actorRole: ex.actorRole,
    credentialFingerprint: ex.credentialFingerprint,
  }
}

function toComputeExprExchange(ex: RecordedRoundExchange): ComputeExprExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody,
    requestJson: ex.requestJson,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
  }
}

function toQueryDiffExchange(ex: RecordedRoundExchange): QueryDiffExchange {
  return {
    exchangeId: ex.exchangeId,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody,
    requestJson: ex.requestJson,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
  }
}

function isTimeoutError(err: unknown): boolean {
  if (err instanceof ProveSandboxTimeoutError) return true
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; message?: unknown }
    if (rec.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return true
    if (typeof rec.message === 'string' && /timed out/i.test(rec.message)) return true
  }
  return false
}

interface RoundExecutionResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

const TENANCY_ORACLES = new Set(['tenancy_canary'])
const RBAC_ORACLES = new Set(['intra_tenant_rbac'])
const COMPUTE_ORACLES = new Set(['compute_expr', 'ssti', 'cmdi', 'code_eval'])
const QUERY_DIFF_ORACLES = new Set(['query_differential', 'sqli_boolean', 'sqli_error', 'nosqli'])

export class CodingProveHost {
  private readonly runId: string
  private readonly targetOrigin: string
  private readonly allowedOrigins: ReadonlySet<string>
  private readonly sendFn: (
    persona: string,
    req: RuntimeHttpRequest,
  ) => Promise<RuntimeHttpResponse>
  private readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  private readonly factLog: HostFactLog | undefined
  private readonly recordedIds: ReadonlySet<string> | undefined
  private readonly getRoleDenialWitnesses: CodingProveHostOptions['getRoleDenialWitnesses']
  private readonly kernel: BoundKernel
  private readonly catalog: ProveDialectsCatalog
  private readonly defaultRoundTimeoutMs: number
  private readonly onCounter: ((name: string, delta?: number) => void) | undefined
  private readonly rwLock = new RouteFamilyRwLock()
  private readonly mintOracle = new HostMintedOracle()
  private readonly wsSend: CodingProveWsSend | undefined
  private readonly external: ProveExternalAdapters
  private externalOobSeq = 0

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
    this.wsSend = opts.sendWebsocket
    this.external = new ProveExternalAdapters(opts.externalOob)
  }

  /**
   * One brokered WebSocket / GraphQL-over-WS conversation (sandbox `kovo.ws` and RPC `ws`). Scope and
   * same-origin `Origin` are host-pinned; persona auth + redaction ride the broker port; minted secrets
   * are substituted on egress and scrubbed on ingress when a round state is bound.
   */
  websocket(input: CodingProveWsInput): Promise<CodingProveWsOutcome> {
    return this.runWebsocket(input, undefined)
  }

  private async runWebsocket(
    input: CodingProveWsInput,
    state: RoundState | undefined,
  ): Promise<CodingProveWsOutcome> {
    this.onCounter?.('coding_prove.ws.calls')
    const mints = state?.mints
    const resolve = (t: string): string => (mints ? replaceHandlesRaw(t, mints) : t)
    let req: ReturnType<typeof planProveWebsocket>
    try {
      if (!this.wsSend)
        throw new ProveWsRequestError('unavailable', 'kovo.ws: no brokered WebSocket port')
      req = planProveWebsocket(
        input,
        { targetOrigin: this.targetOrigin, allowedOrigins: this.allowedOrigins },
        resolve,
      )
    } catch (err) {
      if (err instanceof ProveWsRequestError) this.onCounter?.(`coding_prove.ws.${err.code}`)
      throw err
    }
    const res = await this.wsSend(req.persona ?? null, req)
    return projectProveWebsocket(res, t => (state ? scrubMintedSecretsFromBody(t, state) : t))
  }

  /** Dynamically list all oracles supported by the bound confirmation kernel and prove catalog. */
  listOracles(): readonly string[] {
    const names = new Set<string>(this.kernel.listTerminalOracleClasses())
    for (const d of this.catalog.dialects) names.add(d.oracle)
    return Object.freeze([...names].sort())
  }

  private personaInfoOf(persona: string): CodingProvePersonaInfo {
    const known = this.personaMap.get(persona)
    if (known) return known
    if (persona === 'anonymous') {
      return {
        id: 'anonymous',
        tenant: null,
        role: null,
        authenticated: false,
      }
    }
    const inferred = resolvePersonaIdentity({
      handle: persona,
      roleLabel: persona,
    })
    return {
      id: persona,
      tenant: inferred.tenant,
      role: inferred.role,
      authenticated: true,
    }
  }

  private mintHandle(): string {
    return `__KOVO_MINT_${randomBytes(8).toString('hex')}__`
  }

  private mintUniqueSecret(prefix: string, usedPlaintexts: Set<string>): string {
    for (let i = 0; i < 64; i += 1) {
      const candidate = `${prefix}_${randomBytes(16).toString('hex')}`
      if (!usedPlaintexts.has(candidate)) {
        usedPlaintexts.add(candidate)
        return candidate
      }
    }
    const fallback = `${prefix}_${randomUUID().replace(/-/g, '')}`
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
    let a = 0
    let b = 0
    let expected = ''
    for (let i = 0; i < 64; i += 1) {
      a = randomInt(317, 997)
      b = randomInt(317, 997)
      if (a === b) b = a === 996 ? 317 : a + 1
      expected = String(a * b)
      if (
        expected.length >= 6 &&
        !expected.includes(String(a)) &&
        !expected.includes(String(b)) &&
        !usedPlaintexts.has(expected)
      ) {
        break
      }
    }
    usedPlaintexts.add(expected)
    const expr = `${openDelim}${a}*${b}${closeDelim}`
    const benignLiteral = this.mintUniqueSecret('kovo_ctl', usedPlaintexts)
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
        this.mintOracle.mintBooleanPair(baseValue, {
          ...mintOpts,
          binding: { runId: this.runId },
        }),
    }
    let pair: HostMintedBooleanPair | null = null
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
    if (!pair) {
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
    }
    state.booleanPairs.push(rec)
    return rec
  }

  private async dispatchExchange(
    state: RoundState,
    persona: string,
    rawReq: {
      readonly method?: string | undefined
      readonly url: string
      readonly headers?: Readonly<Record<string, string>> | undefined
      readonly body?: string | undefined
      readonly json?: unknown
      readonly skipOrigin?: boolean | undefined
      readonly role?: string | undefined
    },
  ): Promise<RecordedRoundExchange> {
    const method = (rawReq.method ?? 'GET').toUpperCase()
    const rawHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawReq.headers ?? {})) {
      rawHeaders[k] = String(v)
    }
    let rawBody = rawReq.body
    if (rawBody === undefined && rawReq.json !== undefined) {
      rawBody = JSON.stringify(rawReq.json)
      const hasContentType = Object.keys(rawHeaders).some(k => k.toLowerCase() === 'content-type')
      if (!hasContentType) rawHeaders['content-type'] = 'application/json'
    }

    const usedHandles = new Set<string>([
      ...extractHandles(rawReq.url),
      ...extractHandles(rawBody),
      ...Object.values(rawHeaders).flatMap(v => extractHandles(v)),
    ])

    const resolvedHref = substituteUrlHandles(rawReq.url, this.targetOrigin, state.mints)
    const resolvedUrl = new URL(resolvedHref)
    if (!this.allowedOrigins.has(resolvedUrl.origin)) {
      throw new ProveHttpTransportError(`origin "${resolvedUrl.origin}" is outside allowedOrigins`)
    }
    const resolvedHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawHeaders)) {
      resolvedHeaders[k] = replaceHandlesRaw(v, state.mints)
    }
    const resolvedBody = substituteBodyHandles(rawBody, state.mints)

    let res: RuntimeHttpResponse
    try {
      res = await this.sendFn(persona, {
        method,
        url: resolvedHref,
        headers: resolvedHeaders,
        ...(resolvedBody !== undefined ? { body: resolvedBody } : {}),
        ...(rawReq.skipOrigin !== undefined ? { skipOrigin: rawReq.skipOrigin } : {}),
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      throw new ProveHttpTransportError(msg)
    }

    const seq = ++state.seq
    const exchangeId = res.headers['x-kovo-exchange-id'] ?? `${this.runId}:r${state.round}:x${seq}`
    const pInfo = this.personaInfoOf(persona)
    const credFp =
      pInfo.credentialFingerprint ??
      (pInfo.authenticated
        ? createHash('sha256').update(`${this.runId}:${persona}`).digest('hex').slice(0, 24)
        : null)

    for (const handle of usedHandles) {
      const canary = state.canaries.find(c => c.handle === handle)
      if (canary && !canary.mintedInExchangeId) {
        canary.ownerPersona = persona
        canary.ownerTenant = pInfo.tenant ?? ''
        canary.mintedInExchangeId = exchangeId
        canary.mintedSeq = seq
      }
    }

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
      responseHeaders: res.headers,
      responseBody: res.body,
      responseJson: tryParseJson(res.body),
      actorPersona: persona,
      actorTenant: pInfo.tenant,
      actorRole: pInfo.role,
      credentialFingerprint: credFp,
      ...(rawReq.role ? { roleTag: rawReq.role } : {}),
      usedHandles: [...usedHandles],
    }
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
  ): Promise<void> {
    const targetMethod = (methodOverride ?? probe.method).toUpperCase()
    const hasSameOpAnon = state.exchanges.some(
      e =>
        e.actorPersona === 'anonymous' &&
        e.method === targetMethod &&
        e.pathAndQuery === probe.pathAndQuery,
    )
    if (hasSameOpAnon) return
    try {
      await this.dispatchExchange(state, 'anonymous', {
        method: targetMethod,
        url: `${probe.origin}${probe.pathAndQuery}`,
        ...(!READ_METHODS.has(targetMethod) && probe.requestJson !== undefined ? { json: {} } : {}),
        role: 'anon',
      })
    } catch {
      // Transport failure on automatic anonymous control is captured cleanly as missing control if needed.
    }
  }

  private async settleTenancy(
    state: RoundState,
    input: ProofScriptInput,
  ): Promise<RoundExecutionResult> {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    const mode = (input.mode ?? 'read') as TenancyCanaryMode
    const victimMint = state.canaries.find(c => c.kind === 'victimCanary')
    if (!victimMint) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'missing_host_victim_canary',
        reasonCode: 'missing_host_victim_canary',
        hint: 'Mint victimCanary via kovo.mint("victimCanary") before creating or reading victim state.',
      }
    }
    const mutationMint = state.canaries.find(c => c.kind === 'mutationCanary')

    const victimTenant = victimMint.ownerTenant ?? null
    const victimSetup =
      state.exchanges.find(e => e.roleTag === 'victimSetup') ??
      state.exchanges.find(e => e.exchangeId === victimMint.mintedInExchangeId)
    const probe =
      state.exchanges.find(e => e.roleTag === 'probe') ??
      state.exchanges.find(
        e =>
          e.actorPersona !== 'anonymous' &&
          victimTenant !== null &&
          e.actorTenant !== null &&
          e.actorTenant !== victimTenant,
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

    await this.ensureAnonControl(state, probe)

    const beforeRead =
      state.exchanges.find(e => e.roleTag === 'beforeRead') ??
      state.exchanges.find(
        e =>
          e.seq < probe.seq &&
          e.actorTenant === victimTenant &&
          READ_METHODS.has(e.method) &&
          e.path === probe.path,
      )
    const afterRead =
      state.exchanges.find(e => e.roleTag === 'afterRead') ??
      [...state.exchanges]
        .reverse()
        .find(
          e =>
            e.seq > probe.seq &&
            e.actorTenant === victimTenant &&
            READ_METHODS.has(e.method) &&
            e.path === probe.path,
        )
    const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
    const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
    const controlExchanges = state.exchanges.filter(
      e =>
        e.roleTag === 'control' ||
        (e.actorPersona !== 'anonymous' &&
          e.actorTenant === victimTenant &&
          e.exchangeId !== victimSetup?.exchangeId),
    )

    const hostMintLedger: HostCanaryMintRecord[] = state.canaries
      .filter(c => Boolean(c.ownerPersona && c.ownerTenant))
      .map(c => ({
        canary: c.plaintext,
        ownerPersona: c.ownerPersona!,
        ownerTenant: c.ownerTenant!,
        purpose: c.kind === 'victimCanary' ? 'victim_seed' : 'attacker_mutation',
        ...(c.mintedInExchangeId ? { mintedInExchangeId: c.mintedInExchangeId } : {}),
        ...(c.mintedSeq !== undefined ? { mintedSeq: c.mintedSeq } : {}),
      }))

    const verdict = this.kernel.evaluateTenancyCanary({
      mode,
      victimCanary: victimMint.plaintext,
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
        failedStage: verdict.rejectedBy ?? 'tenancy_canary_rejected',
        reasonCode: verdict.rejectedBy ?? verdict.reason,
        hint: verdict.reason,
      }
    }
    return {
      confirmed: verdict.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: verdict.reason,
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
    const probe =
      state.exchanges.find(e => e.roleTag === 'probe') ??
      state.exchanges.find(
        e =>
          e.actorPersona !== 'anonymous' &&
          (roleRank(normalizeRole(e.actorRole ?? '')) ?? 0) < highRank,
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
        allExchanges: state.exchanges.map(toRbacExchange),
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
        for (const inj of resolved.injectedExchanges) {
          const pInfo = this.personaInfoOf(inj.persona ?? 'anonymous')
          extraTranscript.push({
            exchangeId: inj.exchangeId,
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
          })
        }
      }
    }

    const mutationMint = state.canaries.find(c => c.kind === 'mutationCanary')
    const rbacInput: IntraTenantRbacInput = {
      probeExchange: toRbacExchange(probe),
      premise,
      ...(privControl ? { privilegedControlExchange: toRbacExchange(privControl) } : {}),
      ...(beforeRead ? { beforeReadExchange: toRbacExchange(beforeRead) } : {}),
      ...(afterRead ? { afterReadExchange: toRbacExchange(afterRead) } : {}),
      controlExchanges: controlExchanges.map(toRbacExchange),
      anonExchanges: anonExchanges.map(toRbacExchange),
      transcript: [...extraTranscript, ...state.exchanges.map(toRbacExchange)],
      ...(probe.actorTenant ? { targetTenant: probe.actorTenant } : {}),
      ...(mutationMint ? { readbackMarker: mutationMint.plaintext } : {}),
    }
    const verdict = this.kernel.evaluateIntraTenantRbac(rbacInput)
    const resolvedPath = normalizePathTemplate(probe.path)
    if (!verdict.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: verdict.rejectedBy ?? 'intra_tenant_rbac_rejected',
        reasonCode: verdict.rejectedBy ?? verdict.reason,
        hint: verdict.reason,
      }
    }
    return {
      confirmed: verdict.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: verdict.reason,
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
        failedStage: out.reasonCode,
        reasonCode: out.reasonCode,
        hint: out.reason,
      }
    }
    return {
      confirmed: out.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: out.reasonCode,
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

    const usedPairs = state.booleanPairs
      .map(bp => ({
        bp,
        baseEx: state.exchanges.find(e => e.usedHandles.includes(bp.baseHandle)),
        trueEx: state.exchanges.find(e => e.usedHandles.includes(bp.trueHandle)),
        falseEx: state.exchanges.find(e => e.usedHandles.includes(bp.falseHandle)),
      }))
      .filter(
        (
          row,
        ): row is {
          bp: BooleanMintRecord
          baseEx: RecordedRoundExchange | undefined
          trueEx: RecordedRoundExchange
          falseEx: RecordedRoundExchange
        } => row.trueEx !== undefined && row.falseEx !== undefined,
      )

    if (usedPairs.length === 0) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'missing_host_boolean_pair',
        reasonCode: 'missing_host_boolean_pair',
        hint: 'Mint a boolean predicate pair via kovo.mint("booleanPair", { baseValue, style }) and send base, trueArm, and falseArm.',
      }
    }

    const first = usedPairs[0]!
    const baselineEx =
      first.baseEx ??
      state.exchanges.find(e => e.roleTag === 'baseline' && e.path === first.trueEx.path)
    if (!baselineEx) {
      return {
        confirmed: false,
        pathTemplate: normalizePathTemplate(first.trueEx.path),
        failedStage: 'missing_baseline_exchange',
        reasonCode: 'missing_baseline_exchange',
        hint: 'Send the baseline request carrying pair.base before sending pair.trueArm and pair.falseArm.',
      }
    }

    for (const row of usedPairs) {
      const parity = verifyBooleanArmBaseParity({
        controlValue: row.bp.pair.trueValue,
        variantValue: row.bp.pair.falseValue,
        baselineValue: row.bp.pair.baseValue,
        hostPair: row.bp.pair,
      })
      if (!parity.ok) {
        return {
          confirmed: false,
          pathTemplate: normalizePathTemplate(row.trueEx.path),
          failedStage: 'boolean_arm_parity_failed',
          reasonCode: parity.reason,
          hint: `Host boolean arm parity check failed: ${parity.reason}`,
        }
      }
    }

    let pair2TrueEx: RecordedRoundExchange
    let pair2FalseEx: RecordedRoundExchange
    if (usedPairs.length >= 2) {
      pair2TrueEx = usedPairs[1]!.trueEx
      pair2FalseEx = usedPairs[1]!.falseEx
    } else {
      const secondBp = this.mintBooleanPairRecord(state, usedPlaintexts, {
        baseValue: first.bp.pair.baseValue,
        style: first.bp.pair.style,
        param: first.bp.pair.param ?? null,
      })
      const parity2 = verifyBooleanArmBaseParity({
        controlValue: secondBp.pair.trueValue,
        variantValue: secondBp.pair.falseValue,
        baselineValue: secondBp.pair.baseValue,
        hostPair: secondBp.pair,
      })
      if (!parity2.ok) {
        return {
          confirmed: false,
          pathTemplate: normalizePathTemplate(first.trueEx.path),
          failedStage: 'boolean_arm_parity_failed',
          reasonCode: parity2.reason,
        }
      }
      const replayArm = async (
        src: RecordedRoundExchange,
        oldHandle: string,
        newHandle: string,
      ): Promise<RecordedRoundExchange> => {
        const swap = (s: string | undefined): string | undefined =>
          s === undefined ? undefined : s.split(oldHandle).join(newHandle)
        const hdrs: Record<string, string> = {}
        for (const [k, v] of Object.entries(src.rawRequestHeaders)) {
          hdrs[k] = swap(v) ?? v
        }
        return this.dispatchExchange(state, src.actorPersona, {
          method: src.method,
          url: swap(src.rawRequestUrl) ?? src.rawRequestUrl,
          headers: hdrs,
          body: swap(src.rawRequestBody),
        })
      }
      pair2TrueEx = await replayArm(first.trueEx, first.bp.trueHandle, secondBp.trueHandle)
      pair2FalseEx = await replayArm(first.falseEx, first.bp.falseHandle, secondBp.falseHandle)
    }

    const out = dispatchNonAuthzCustody({
      family: 'query_differential',
      input: {
        vulnClass,
        baseline: toQueryDiffExchange(baselineEx),
        pair1: {
          trueStep: toQueryDiffExchange(first.trueEx),
          falseStep: toQueryDiffExchange(first.falseEx),
        },
        pair2: {
          trueStep: toQueryDiffExchange(pair2TrueEx),
          falseStep: toQueryDiffExchange(pair2FalseEx),
        },
      },
    })
    const resolvedPath = normalizePathTemplate(first.trueEx.path)
    if (!out.confirmed) {
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: out.reasonCode,
        reasonCode: out.reasonCode,
        hint: out.reason,
      }
    }
    return {
      confirmed: out.confirmed,
      pathTemplate: resolvedPath,
      reasonCode: out.reasonCode,
      receipt: {
        oracle: out.oracle,
        vulnClass,
        witnessId: out.witnessId,
        exchangeIds: [
          baselineEx.exchangeId,
          first.trueEx.exchangeId,
          first.falseEx.exchangeId,
          pair2TrueEx.exchangeId,
          pair2FalseEx.exchangeId,
        ],
      },
    }
  }

  private settleTerminalFallback(state: RoundState, input: ProofScriptInput): RoundExecutionResult {
    const pathTemplate = this.inferPathTemplate(input, state.exchanges)
    if (!this.factLog || state.exchanges.length === 0) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'oracle_not_routable',
        reasonCode: 'oracle_not_routable',
        hint: `Oracle "${input.oracle}" requires recorded fact-log evidence.`,
      }
    }
    const refs = state.exchanges
      .map(e => e.exchangeId)
      .filter(id => !this.recordedIds || this.recordedIds.has(id))
    if (refs.length === 0) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'evidence_not_in_fact_log',
        reasonCode: 'evidence_not_in_fact_log',
      }
    }
    const v8Family = this.kernel.terminalOracles
      .listRegisteredV8Families()
      .find(f => f === input.oracle)
    if (v8Family !== undefined) {
      const res = this.kernel.evaluateTerminalOracle(
        this.factLog,
        {
          kind: 'v8_family',
          family: v8Family,
          rawInput: {
            hypothesis: input.hypothesis ?? `Verified ${input.oracle}`,
            opId: input.opId ?? null,
            exchangeIds: refs,
          },
        },
        { runId: this.runId, allowedExchangeIds: new Set(refs) },
      )
      return res.confirmed
        ? {
            confirmed: res.confirmed,
            pathTemplate,
            reasonCode: res.reason,
            receipt: { oracle: input.oracle, exchangeIds: refs },
          }
        : {
            confirmed: false,
            pathTemplate,
            failedStage: res.reason,
            reasonCode: res.reason,
          }
    }
    const resolvedSpec = this.kernel.terminalOracles.resolveOracleSpec({
      vulnClass: input.oracle,
    })
    if (resolvedSpec === null) {
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'oracle_not_routable',
        reasonCode: 'oracle_not_routable',
      }
    }
    const last = state.exchanges[state.exchanges.length - 1]!
    const res = this.kernel.evaluateTerminalOracle(
      this.factLog,
      {
        kind: 'single_hop',
        receipt: {
          vulnClass: input.oracle,
          target: {
            origin: last.origin,
            method: last.method,
            pathAndQuery: last.pathAndQuery,
          },
          exchangeIds: refs,
          claimedDelta: input.hypothesis ?? `Verified ${input.oracle}`,
        },
      },
      { runId: this.runId, allowedExchangeIds: new Set(refs) },
    )
    return res.confirmed
      ? {
          confirmed: res.confirmed,
          pathTemplate,
          reasonCode: res.reason,
          receipt: { oracle: input.oracle, exchangeIds: refs },
        }
      : {
          confirmed: false,
          pathTemplate,
          failedStage: res.reason,
          reasonCode: res.reason,
        }
  }

  private async runIsolatedRound(
    round: 1 | 2,
    input: ProofScriptInput,
    usedPlaintexts: Set<string>,
    timeoutMs: number,
  ): Promise<RoundExecutionResult> {
    const state: RoundState = {
      round,
      mints: new Map(),
      canaries: [],
      mathChallenges: [],
      booleanPairs: [],
      exchanges: [],
      deferred: [],
      externalOob: [],
      traversals: [],
      seq: 0,
    }

    const kovoApi = Object.freeze({
      round,
      args: Object.freeze({ ...(input.args ?? {}) }),
      http: async (
        persona: string,
        req: {
          readonly method?: string
          readonly url: string
          readonly headers?: Readonly<Record<string, string>>
          readonly body?: string
          readonly json?: unknown
          readonly skipOrigin?: boolean
          readonly role?: string
        },
      ) => {
        if (typeof persona !== 'string' || persona.trim().length === 0) {
          throw new TypeError('kovo.http requires a non-empty persona string')
        }
        if (!req || typeof req !== 'object' || typeof req.url !== 'string') {
          throw new TypeError('kovo.http requires a request object with a url string')
        }
        const recorded = await this.dispatchExchange(state, persona, req)
        const scrubbedBody = scrubMintedSecretsFromBody(recorded.responseBody, state)
        return Object.freeze({
          status: recorded.status,
          headers: Object.freeze({ ...recorded.responseHeaders }),
          body: scrubbedBody,
          exchangeId: recorded.exchangeId,
          json: () => tryParseJson(scrubbedBody),
        })
      },
      mint: (kind: ProveMintKind, mintOpts?: Record<string, unknown>) => {
        if (!ALLOWED_MINT_KINDS.has(kind)) {
          throw new TypeError(`kovo.mint: unsupported mint kind "${String(kind)}"`)
        }
        if (kind === 'victimCanary' || kind === 'mutationCanary') {
          const plaintext = this.mintUniqueSecret('kovo_tc', usedPlaintexts)
          const handle = this.mintHandle()
          state.mints.set(handle, { handle, kind, plaintext })
          state.canaries.push({ handle, kind, plaintext })
          return handle
        }
        if (kind === 'oobCanary' && this.external.externalOobActive) {
          const ext = this.external.mintOob(this.runId, ++this.externalOobSeq)
          const handle = this.mintHandle()
          state.mints.set(handle, { handle, kind, plaintext: ext.url })
          state.externalOob.push(ext)
          return handle
        }
        if (kind === 'oobCanary' || kind === 'fsSentinel') {
          const prefix = kind === 'oobCanary' ? 'kovo_oob' : 'kovo_fs'
          const plaintext = this.mintUniqueSecret(prefix, usedPlaintexts)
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
      ws: (req: CodingProveWsInput) => this.runWebsocket(req, state),
      externalTraversal: async (req: CodingProveTraversalInput) => {
        const witness = await this.external.runTraversal(
          this.targetOrigin,
          req,
          async (origin, path) => {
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
          },
        )
        state.traversals.push(witness)
        return Object.freeze({
          differentialHeld: witness.differentialHeld,
          rejections: [...witness.rejections],
        })
      },
      defer: (fn: unknown) => {
        if (typeof fn !== 'function') {
          throw new TypeError('kovo.defer requires a function')
        }
        state.deferred.push(fn as () => unknown)
      },
    })

    const sandbox = Object.create(null) as Record<string, unknown>
    sandbox.kovo = kovoApi
    sandbox.URL = URL
    sandbox.URLSearchParams = URLSearchParams
    sandbox.JSON = JSON
    sandbox.Math = Math
    sandbox.Number = Number
    sandbox.String = String
    sandbox.Boolean = Boolean
    sandbox.Array = Array
    sandbox.Object = Object
    sandbox.Map = Map
    sandbox.Set = Set
    sandbox.RegExp = RegExp
    sandbox.Date = Date
    sandbox.Promise = Promise
    sandbox.Error = Error
    sandbox.TypeError = TypeError
    sandbox.encodeURIComponent = encodeURIComponent
    sandbox.decodeURIComponent = decodeURIComponent
    sandbox.btoa = btoa
    sandbox.atob = atob

    const vmContext = createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
    })

    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const wrappedSource = `(async () => {\n${input.script}\n})()`
      const script = new Script(wrappedSource, {
        filename: `kovo-prove-r${round}.js`,
      })
      const runPromise = Promise.resolve(
        script.runInContext(vmContext, {
          timeout: timeoutMs,
        }) as Promise<unknown>,
      )
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(
            new ProveSandboxTimeoutError(
              `Verification script round ${round} exceeded ${timeoutMs}ms timeout`,
            ),
          )
        }, timeoutMs)
      })
      await Promise.race([runPromise, timeoutPromise])
    } catch (err) {
      const pathTemplate = this.inferPathTemplate(input, state.exchanges)
      const msg = err instanceof Error ? err.message : String(err)
      if (isTimeoutError(err)) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'sandbox_timeout',
          reasonCode: 'sandbox_timeout',
          errorClass: 'sandbox_timeout',
          hint: msg,
        }
      }
      if (err instanceof ProveHttpTransportError) {
        return {
          confirmed: false,
          pathTemplate,
          failedStage: 'http_error',
          reasonCode: 'http_error',
          errorClass: 'http_error',
          hint: msg,
        }
      }
      return {
        confirmed: false,
        pathTemplate,
        failedStage: 'script_error',
        reasonCode: 'script_error',
        errorClass: 'script_error',
        hint: msg,
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      for (const cleanup of [...state.deferred].reverse()) {
        try {
          await Promise.resolve(cleanup())
        } catch {
          // Deferred cleanup errors never mask the verification verdict.
        }
      }
    }

    const gate = await this.external.preGate(state.externalOob, state.traversals)
    if (gate) {
      this.onCounter?.(`coding_prove.external.${gate.reasonCode}`)
      const pathTemplate = this.inferPathTemplate(input, state.exchanges)
      return { confirmed: false, pathTemplate, failedStage: 'external_pre_gate', ...gate }
    }
    // Settle strictly through the untouched confirmation kernel (script return value is ignored).
    const oracleLower = input.oracle.trim().toLowerCase()
    if (TENANCY_ORACLES.has(oracleLower)) {
      return this.settleTenancy(state, input)
    }
    if (RBAC_ORACLES.has(oracleLower)) {
      return this.settleIntraTenantRbac(state, input)
    }
    if (COMPUTE_ORACLES.has(oracleLower)) {
      return this.settleComputeExpr(state, input, usedPlaintexts)
    }
    if (QUERY_DIFF_ORACLES.has(oracleLower)) {
      return this.settleQueryDifferential(state, input, usedPlaintexts)
    }
    return this.settleTerminalFallback(state, input)
  }

  /**
   * Execute a verification script in two strictly isolated rounds.
   * Confirmed ONLY when BOTH Round 1 and Round 2 independently confirm via the confirmation kernel.
   */
  async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
    this.onCounter?.('coding_prove.calls')
    const timeoutMs =
      typeof input.timeoutMs === 'number' && Number.isFinite(input.timeoutMs) && input.timeoutMs > 0
        ? Math.floor(input.timeoutMs)
        : this.defaultRoundTimeoutMs
    const isReadOnly =
      input.mode === 'read' ||
      QUERY_DIFF_ORACLES.has(input.oracle.trim().toLowerCase()) ||
      COMPUTE_ORACLES.has(input.oracle.trim().toLowerCase())
    const lockKey = routeFamilyKeyOf(this.targetOrigin, input.targetPath ?? '/')
    const release = await this.rwLock.acquire(lockKey, isReadOnly ? 'read' : 'write')
    const usedPlaintexts = new Set<string>()
    try {
      const r1 = await this.runIsolatedRound(1, input, usedPlaintexts, timeoutMs)
      if (!r1.confirmed) {
        this.onCounter?.(`coding_prove.rejected.${r1.reasonCode}`)
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          ...(r1.pathTemplate ? { pathTemplate: r1.pathTemplate } : {}),
          ...(r1.failedStage ? { failedStage: r1.failedStage } : {}),
          reasonCode: r1.reasonCode,
          ...(r1.errorClass ? { errorClass: r1.errorClass } : {}),
          ...(r1.hint ? { hint: r1.hint } : {}),
        }
      }

      const r2 = await this.runIsolatedRound(2, input, usedPlaintexts, timeoutMs)
      if (!r2.confirmed) {
        this.onCounter?.(`coding_prove.rejected.${r2.reasonCode}`)
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 2,
          ...(r2.pathTemplate ? { pathTemplate: r2.pathTemplate } : {}),
          ...(r2.failedStage ? { failedStage: r2.failedStage } : {}),
          reasonCode: r2.reasonCode,
          ...(r2.errorClass ? { errorClass: r2.errorClass } : {}),
          ...(r2.hint ? { hint: r2.hint } : {}),
        }
      }

      this.onCounter?.('coding_prove.confirmed')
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
