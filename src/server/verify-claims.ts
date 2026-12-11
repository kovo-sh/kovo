// Layer-3 verification transcript store: host-signed exchange records, host stamps, and
// composite-verification ledger entries (leaf module).
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import type { RoleName } from './oracle-invariants.ts'
import type {
  HostMintedExpressionChallenge,
  HostMintedRedirectCanary,
  HostMintedTimingChallenge,
  HostStampedBooleanPair,
} from './proof-receipt.ts'

const MAX_RECORDED_BODY_BYTES = 512 * 1024
const MAX_TRANSCRIPT_EXCHANGES = 512

type StrMap = Record<string, string>

export type VerifyExchangeOp =
  | 'http'
  | 'http2'
  | 'browser'
  | 'oob'
  | 'transcript'
  | 'race'
  | 'capability'
  | 'crypto'
  | 'async_poll'

export interface VerifyTranscriptRequest {
  origin: string
  method: string
  pathAndQuery: string
  headers: StrMap
  bodyBytes: number
  bodySha256: string
  personaHandle?: string | null
  sessionRole?: string | null
  actorRoleLabel?: string | null
  actorTenant?: string | null
  actorPrivilege?: RoleName | null
  consumedCapabilityId?: string | null
  derivedFromCapabilityId?: string | null
  nonce: string
}

export interface VerifyTranscriptResponse {
  status: number
  headers: StrMap
  bodyBytes: number
  bodySha256: string
  mediaType: string
  redirectOrigins?: string[]
  finalPathAndQuery?: string
}

export interface VerifyTranscriptArtifact {
  kind: 'oob-mint' | 'browser' | 'timing' | 'capability' | 'crypto' | 'async_poll'
  token?: string
  url?: string
  dnsHost?: string
  hit?: boolean
  executedSentinels?: string[]
  domHtmlSha256?: string
  capabilityHandle?: string
  derivedFromCapabilityId?: string
  derivedCapabilityId?: string
  alg?: string
  artifactDigest?: string
  pollRecordId?: string
  converged?: boolean
  tTriggerMs?: number
  tObservedMs?: number
}

const HOST_STAMP_KEYS = [
  'hostExpressionChallenge',
  'hostTimingStamp',
  'hostBooleanPair',
  'hostRedirectHost',
  'hostRedirectCanary',
] as const

export interface VerifyTranscriptRecord {
  exchangeId: string
  seq: number
  op: VerifyExchangeOp
  raceTransport?: 'h2-single-packet' | 'http1-fallback'
  startedAt: number
  durationMs: number
  request?: VerifyTranscriptRequest
  response?: VerifyTranscriptResponse
  artifact?: VerifyTranscriptArtifact
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostTimingStamp?: HostMintedTimingChallenge
  hostBooleanPair?: HostStampedBooleanPair
  hostRedirectHost?: string | null
  hostRedirectCanary?: HostMintedRedirectCanary
  error?: string
  errorCode?: 'denied' | 'failed' | 'approval_required'
  signature: string
}

type HostStampFields = Pick<VerifyTranscriptRecord, (typeof HOST_STAMP_KEYS)[number]>

function pickHostStamps(
  src: Partial<HostStampFields>,
  allowFalsy = false,
): Partial<HostStampFields> {
  const out: Record<string, unknown> = {}
  for (const k of HOST_STAMP_KEYS) {
    if (!Object.hasOwn(src, k)) continue
    const v = src[k]
    if (allowFalsy || k === 'hostRedirectHost' ? v !== undefined : Boolean(v)) out[k] = v
  }
  return out as Partial<HostStampFields>
}

export interface TranscriptSummary {
  exchangeId: string
  seq: number
  op: VerifyExchangeOp
  method: string | null
  pathAndQuery: string | null
  origin: string | null
  status: number | null
  durationMs: number
  error: string | null
  signature: string
  role?: string
  personaHandle?: string | null
  hit?: boolean
}

export interface TranscriptCompositeVerification {
  verificationId: string
  seq: number
  chainId: string
  terminalVulnClass: string
  replayMode: 'fresh_clean_replay' | 'one_shot_transcript'
  hopCount: number
  confirmed: boolean
  verifiedEdgeCount: number
  reason: string
  failedStage?: string
  rejectedBy: string | null
  missingEvidence: string[]
  exchangeIds: string[]
  terminalExchangeId?: string | null
  route?: string | null
  signature: string
}

const OOB_ROLES: Readonly<StrMap> = { MINT: 'oob_mint', SUBSCRIBE: 'pending_oob', WAIT: 'oob_wait' }

export class TranscriptStore {
  private readonly secret: Buffer
  readonly runId?: string
  private readonly records = new Map<string, VerifyTranscriptRecord>()
  private readonly bodies = new Map<string, string>()
  private readonly requestBodies = new Map<string, string>()
  private readonly compositeVerifications = new Map<string, TranscriptCompositeVerification>()
  private readonly inFlight = new Map<
    string,
    { id: string; method: string; pathAndQuery: string; origin?: string; startedAt: number }
  >()
  private seq = 0
  private inFlightSeq = 0

  constructor(secret?: Buffer, opts?: { runId?: string }) {
    this.secret = secret ?? randomBytes(32)
    if (opts?.runId?.trim()) this.runId = opts.runId.trim()
  }

  get size(): number {
    return this.records.size
  }
  private hmac(payload: string): string {
    return createHmac('sha256', this.secret).update(payload).digest('hex')
  }
  private sign(r: Omit<VerifyTranscriptRecord, 'signature'>): string {
    return this.hmac(JSON.stringify(r))
  }
  private signComp(r: Omit<TranscriptCompositeVerification, 'signature'>): string {
    return this.hmac(`composite:${JSON.stringify(r)}`)
  }

  recordCompositeVerification(
    input: Omit<TranscriptCompositeVerification, 'verificationId' | 'seq' | 'signature'>,
  ): TranscriptCompositeVerification {
    const verificationId = `gc-${randomUUID()}`,
      unsigned = { verificationId, seq: ++this.seq, ...input }
    const rec: TranscriptCompositeVerification = { ...unsigned, signature: this.signComp(unsigned) }
    this.compositeVerifications.set(verificationId, rec)
    return rec
  }

  getCompositeVerification(id: string): TranscriptCompositeVerification | undefined {
    return this.compositeVerifications.get(id)
  }
  listCompositeVerifications(): readonly TranscriptCompositeVerification[] {
    return [...this.compositeVerifications.values()]
  }
  latestCompositeVerification(): TranscriptCompositeVerification | undefined {
    return this.listCompositeVerifications().at(-1)
  }
  private storeBody(map: Map<string, string>, id: string, raw: string | undefined): void {
    if (isStr(raw) && raw.length > 0) map.set(id, raw.slice(0, MAX_RECORDED_BODY_BYTES))
  }

  record(
    input: Omit<VerifyTranscriptRecord, 'exchangeId' | 'seq' | 'signature'> & {
      body?: string
      rawRequestBody?: string
    },
  ): VerifyTranscriptRecord {
    this.seq += 1
    const exchangeId = `gx-${randomUUID()}`
    const unsigned: Omit<VerifyTranscriptRecord, 'signature'> = {
      exchangeId,
      seq: this.seq,
      op: input.op,
      ...(input.raceTransport ? { raceTransport: input.raceTransport } : {}),
      startedAt: input.startedAt,
      durationMs: Math.max(0, Math.round(input.durationMs)),
      ...(input.request ? { request: input.request } : {}),
      ...(input.response ? { response: input.response } : {}),
      ...(input.artifact ? { artifact: input.artifact } : {}),
      ...pickHostStamps(input),
      ...(input.error ? { error: input.error.slice(0, 1024) } : {}),
      ...(input.errorCode ? { errorCode: input.errorCode } : {}),
    }
    const rec: VerifyTranscriptRecord = { ...unsigned, signature: this.sign(unsigned) }
    this.records.set(exchangeId, rec)
    this.storeBody(this.bodies, exchangeId, input.body)
    this.storeBody(this.requestBodies, exchangeId, input.rawRequestBody)
    if (this.records.size > MAX_TRANSCRIPT_EXCHANGES) {
      const oldest = this.records.keys().next().value
      if (oldest !== undefined) {
        this.records.delete(oldest)
        this.bodies.delete(oldest)
        this.requestBodies.delete(oldest)
      }
    }
    return rec
  }

  /** R3-16 / R3-05 S5: Persist post-send exchange-bound host stamps (strict 5-key allowlist). */
  updateHostStamps(
    exchangeId: string,
    stamps: Partial<HostStampFields>,
  ): VerifyTranscriptRecord | null {
    const existing = this.records.get(exchangeId)
    if (!existing) return null
    const { signature: _sig, ...rest } = existing
    const unsigned: Omit<VerifyTranscriptRecord, 'signature'> = {
      ...rest,
      ...pickHostStamps(stamps, true),
    }
    const updated: VerifyTranscriptRecord = { ...unsigned, signature: this.sign(unsigned) }
    this.records.set(exchangeId, updated)
    return updated
  }

  get(id: string): VerifyTranscriptRecord | undefined {
    return this.records.get(id)
  }
  body(id: string): string | undefined {
    return this.bodies.get(id)
  }
  requestBody(id: string): string | undefined {
    return this.requestBodies.get(id)
  }
  list(): VerifyTranscriptRecord[] {
    return [...this.records.values()]
  }
  beginInFlight(input: {
    method: string
    pathAndQuery?: string
    origin?: string
    startedAt: number
  }): string {
    const id = `inflight-${++this.inFlightSeq}`,
      entry = {
        id,
        method: input.method.toUpperCase(),
        pathAndQuery: input.pathAndQuery || '/',
        startedAt: Number.isFinite(input.startedAt) ? input.startedAt : 0,
      }
    this.inFlight.set(id, input.origin ? { ...entry, origin: input.origin } : entry)
    return id
  }
  endInFlight(id: string): void {
    this.inFlight.delete(id)
  }
  listInFlight(): ReadonlyArray<{
    id: string
    method: string
    pathAndQuery: string
    origin?: string
    startedAt: number
  }> {
    return [...this.inFlight.values()]
  }

  summaries(): TranscriptSummary[] {
    return this.list().map(r => {
      const method = r.request?.method ?? null
      const role =
        r.request?.sessionRole ??
        (r.op === 'oob'
          ? ((method && Object.hasOwn(OOB_ROLES, method) ? OOB_ROLES[method] : undefined) ??
            'oob_check')
          : r.op === 'browser' || r.op === 'race'
            ? r.op
            : 'setup')
      return {
        exchangeId: r.exchangeId,
        seq: r.seq,
        op: r.op,
        method,
        pathAndQuery: r.request?.pathAndQuery ?? null,
        origin: r.request?.origin ?? null,
        status: recordStatus(r),
        durationMs: r.durationMs,
        error: r.error ?? null,
        signature: r.signature,
        role,
        personaHandle: r.request?.personaHandle ?? null,
        ...(r.artifact?.hit !== undefined ? { hit: r.artifact.hit } : {}),
      }
    })
  }

  digest(): string {
    const h = createHmac('sha256', this.secret)
    for (const r of this.list()) h.update(r.signature).update('\0')
    for (const c of this.compositeVerifications.values()) h.update(c.signature).update('\0')
    return h.digest('hex')
  }

  verifySignatures(): boolean {
    const ok = (s: string, e: string) =>
      s.length === e.length && timingSafeEqual(Buffer.from(s), Buffer.from(e))
    for (const { signature, ...u } of this.records.values())
      if (!ok(signature, this.sign(u))) return false
    for (const { signature, ...u } of this.compositeVerifications.values())
      if (!ok(signature, this.signComp(u))) return false
    return true
  }
}

export function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
}

const isStr = (v: unknown): v is string => typeof v === 'string'

const recordStatus = (r: VerifyTranscriptRecord | null | undefined): number | null =>
  r?.response?.status != null && Number.isFinite(Number(r.response.status))
    ? Number(r.response.status)
    : null
