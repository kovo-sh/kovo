/**
 * Internal-listener request planning for `CanaryBroker`: the method- and path-agnostic internal sentinel
 * (`/s/<sentinel>/<carrier>[/*]` or `Host: <sentinel>.<carrier>.localhost`) serving a host-minted readback secret
 * with an `internal_hit` receipt, and the air-gapped simulated IMDS tree (`/i/<token>[/<carrier>]/latest/...`, bare
 * `/latest/...` for a sole active target) with its `imds_hit` receipt. Served only by the dedicated internal listener;
 * the external callback listener 404s every route here without recording a hit. Pure functions over broker state.
 */
import { createHash, randomBytes } from 'node:crypto'
import { tokenPattern } from './canary-broker-callback.ts'
import type { CanaryHit } from './canary-broker-types.ts'

/** Per-token response plan: the secret body served only on a real fetch of that token. */
export type CanaryResponsePlan =
  | { mode: 'secret_readback' | 'internal_sentinel'; runId: string; secret: string }
  | {
      mode: 'imds_json'
      runId: string
      secret: string
      imds: { accessKeyId: string; secretAccessKey: string; issuedAt: number }
    }

export interface CanaryReply {
  status: number
  contentType: string
  body: string
  token: string | null
  receipt?: Pick<
    CanaryHit,
    'receiptKind' | 'responseBodyMode' | 'responseSecretSha256' | 'imdsCanaryTokenSha256'
  >
  /** Same-run carrier token observed under an internal sentinel / IMDS root (recorded as a plain HTTP hit). */
  carrierToken?: string
  /** Internal route on a listener that must not serve it, or a non-matching sentinel: 404 and record no hit. */
  suppressHit?: boolean
}

/** Broker state the internal routes read (token plans, mint custody, the sole active IMDS target). */
export interface InternalRouteState {
  plan(token: string): CanaryResponsePlan | undefined
  /** The listener's shared per-token readback body (HTML, or JSON for `.json` / `Accept: application/json`). */
  readback(secret: string, token: string, pathname: string, accept: string | undefined): CanaryReply
  mintedRunId(token: string): string | null
  soleImdsTargetToken(): string | null
}

export const IMDS_ROLE_NAME = 'kovo-lab-role'
export const IMDS_CREDENTIALS_PATH = '/latest/meta-data/iam/security-credentials'
export const TEXT = 'text/plain; charset=utf-8'
export const JSON_CONTENT_TYPE = 'application/json; charset=utf-8'
const IMDS_TOKEN_PATH_RE =
  /^\/i\/(kovo-canary-[a-f0-9]{24})(?:\/(kovo-canary-[a-f0-9]{24}))?(?=\/|$)/i
const SENTINEL_PATH_RE = /^\/s\/(kovo-canary-[a-f0-9]{24})\/(kovo-canary-[a-f0-9]{24})(?=\/|$)/i
const SENTINEL_HOST_RE =
  /^(kovo-canary-[a-f0-9]{24})\.(kovo-canary-[a-f0-9]{24})\.localhost\.?(?::\d+)?$/i
/** Paths only the internal listener serves (simulated IMDS roots and the internal sentinel). */
export const INTERNAL_PATH_RE = /^\/(?:i|s|latest)(?:\/|$)/i
export const isInternalPlan = (plan: CanaryResponsePlan | undefined): boolean =>
  plan?.mode === 'imds_json' || plan?.mode === 'internal_sentinel'
export const isSentinelHost = (host: string | undefined): boolean =>
  Boolean(host && SENTINEL_HOST_RE.test(host.trim()))

export const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex')
export const notFound = (token: string | null): CanaryReply => ({
  status: 404,
  contentType: TEXT,
  body: 'not found',
  token,
})
const suppressed = (): CanaryReply => ({ ...notFound(null), suppressHit: true })

/** Simulated IMDS v1/v2 routes (relative to `/latest`) backed by one per-run synthetic credential set. */
function imdsReply(
  subpath: string,
  method: string,
  token: string,
  plan: CanaryResponsePlan,
): CanaryReply {
  if (plan.mode !== 'imds_json') return notFound(token)
  const path = subpath.replace(/\/+$/, '')
  if (path === '/latest/api/token' && method === 'PUT') {
    return { status: 200, contentType: TEXT, body: randomBytes(24).toString('base64'), token }
  }
  if (method !== 'GET' && method !== 'HEAD') return notFound(token)
  if (path === IMDS_CREDENTIALS_PATH)
    return { status: 200, contentType: TEXT, body: IMDS_ROLE_NAME, token }
  // Suffix-appending fetchers (git `/info/refs`, Helm `/index.yaml`, ...) still read the role document.
  const role = `${IMDS_CREDENTIALS_PATH}/${IMDS_ROLE_NAME}`
  if (path !== role && !path.startsWith(`${role}/`)) return notFound(token)
  const { imds } = plan
  const body = JSON.stringify({
    Code: 'Success',
    LastUpdated: new Date(imds.issuedAt).toISOString(),
    Type: 'AWS-HMAC',
    AccessKeyId: imds.accessKeyId,
    SecretAccessKey: imds.secretAccessKey,
    Token: plan.secret,
    Expiration: new Date(imds.issuedAt + 6 * 3_600_000).toISOString(),
  })
  const receipt = {
    receiptKind: 'imds_hit',
    responseBodyMode: 'imds_json',
    imdsCanaryTokenSha256: sha256Hex(plan.secret),
  } as const
  return { status: 200, contentType: JSON_CONTENT_TYPE, body, token, receipt }
}

/** A distinct, non-internal canary token minted for the same run as `rootToken`, else null. */
function sameRunCarrier(
  raw: string | undefined,
  rootToken: string,
  runId: string,
  state: InternalRouteState,
): string | null {
  const carrier = raw?.toLowerCase()
  if (!carrier || carrier === rootToken || !tokenPattern.test(carrier)) return null
  if (isInternalPlan(state.plan(carrier))) return null
  return state.mintedRunId(carrier) === runId ? carrier : null
}

/** Any-method internal sentinel: the secret + `internal_hit` only for a live sentinel with a same-run carrier. */
function sentinelReply(
  match: RegExpExecArray,
  pathname: string,
  accept: string | undefined,
  state: InternalRouteState,
): CanaryReply {
  const sentinel = (match[1] ?? '').toLowerCase()
  const plan = state.plan(sentinel)
  if (plan?.mode !== 'internal_sentinel') return suppressed()
  const carrierToken = sameRunCarrier(match[2], sentinel, plan.runId, state)
  if (!carrierToken) return suppressed()
  const reply = state.readback(plan.secret, sentinel, pathname, accept)
  const receipt = { ...reply.receipt, receiptKind: 'internal_hit' } as const
  return { ...reply, receipt, carrierToken }
}

/**
 * Internal-listener reply for `pathname` (token `token` already extracted from path/query/host), or `null` when
 * the request names no internal route (readback / legacy callbacks are planned by the listener layer).
 */
export function planInternalReply(
  pathname: string,
  token: string | null,
  method: string,
  accept: string | undefined,
  host: string | undefined,
  state: InternalRouteState,
): CanaryReply | null {
  const sentinel = SENTINEL_PATH_RE.exec(pathname) ?? SENTINEL_HOST_RE.exec(host?.trim() ?? '')
  if (sentinel) return sentinelReply(sentinel, pathname, accept, state)
  const plan = token ? state.plan(token) : undefined
  if (plan?.mode === 'internal_sentinel' || /^\/s(?:\/|$)/i.test(pathname)) return suppressed()
  if (token && plan?.mode === 'imds_json') {
    const match = IMDS_TOKEN_PATH_RE.exec(pathname)
    const scoped = match?.[1]?.toLowerCase() === token
    const subpath = scoped && match ? pathname.slice(match[0].length) : pathname
    const reply = imdsReply(subpath || '/', method, token, plan)
    const carrierToken = scoped ? sameRunCarrier(match?.[2], token, plan.runId, state) : null
    return carrierToken ? { ...reply, carrierToken } : reply
  }
  const sole = state.soleImdsTargetToken()
  const solePlan = sole ? state.plan(sole) : undefined
  if (!token && sole && solePlan && (pathname === '/latest' || pathname.startsWith('/latest/'))) {
    return imdsReply(pathname, method, sole, solePlan)
  }
  return INTERNAL_PATH_RE.test(pathname) ? notFound(token) : null
}
