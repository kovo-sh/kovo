/**
 * Zero-dependency Azure Blob REST client (Node `fetch` only) for the fleet durable-state layer
 * (scripts/durable-blob-sync.mts). It speaks exactly five operations against one container URL + SAS token:
 *
 *   - `Put Blob` (`x-ms-blob-type: BlockBlob`), optionally create-only (`If-None-Match: *`).
 *   - `Get Blob`.
 *   - `List Blobs` (`restype=container&comp=list&prefix=`), following `NextMarker` pages (Cold-DR restore).
 *   - `Lease Blob` (`comp=lease`): 60-second single-writer `acquire` / `renew` / `release`.
 *
 * There is deliberately no delete or snapshot-delete operation: the durable store is append-only (remote history
 * lives in blob versioning / soft delete), so no caller can erase it through this module.
 *
 * Every result is a closed discriminated union. A lease `409` / `412` is `conflict` (another writer holds the lease,
 * or ours was lost) and callers MUST stop writing / promoting on it — never retry it into success. Transient
 * failures (`408`, `429`, `5xx`, network errors) retry with exponential backoff inside an operator wall-clock
 * deadline; the last failure surfaces with its HTTP status, Azure `x-ms-error-code` and attempt count. SAS tokens
 * are never echoed into results or errors.
 */
import { setTimeout as sleep } from 'node:timers/promises'

export type SasToken = string & { readonly __brand: 'SasToken' }
export type LeaseId = string & { readonly __brand: 'LeaseId' }

/** Azure Blob lease duration this module uses (seconds; the single-writer failover lease is 60s). */
export const LEASE_DURATION_SECONDS = 60
/** Largest single-shot `Put Blob` body Azure accepts (5000 MiB); larger files need Put Block (not used here). */
export const PUT_BLOB_MAX_BYTES = 5000 * 1024 * 1024
/** Upper bound of one backoff sleep; the operator deadline (`RetryPolicy.deadlineMs`) bounds the whole retry loop. */
export const MAX_BACKOFF_DELAY_MS = 30_000
const API_VERSION = '2023-11-03'

export type RetryPolicy = {
  /** First backoff delay; attempt n sleeps `baseDelayMs * 2^(n-1)` (capped at MAX_BACKOFF_DELAY_MS). */
  readonly baseDelayMs: number
  /** Wall-clock budget for one operation including all retries (operator budget, not a count cap). */
  readonly deadlineMs: number
}

export type BlobContainer = {
  /** Container URL, e.g. `https://<account>.blob.core.windows.net/<container>` (or a loopback mock). */
  readonly url: URL
  readonly sas: SasToken
  readonly retry: RetryPolicy
}

export type BlobFailure =
  | {
      readonly kind: 'http'
      readonly status: number
      readonly errorCode: string
      readonly attempts: number
    }
  | { readonly kind: 'network'; readonly message: string; readonly attempts: number }
  | { readonly kind: 'too_large'; readonly bytes: number; readonly limitBytes: number }
  | { readonly kind: 'protocol'; readonly detail: string }

export type PutBlobResult =
  | { readonly kind: 'stored'; readonly etag: string }
  | { readonly kind: 'conflict'; readonly status: 409 | 412; readonly errorCode: string }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

export type GetBlobResult =
  | { readonly kind: 'found'; readonly body: Buffer }
  | { readonly kind: 'not_found' }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

export type ListBlobsResult =
  | { readonly kind: 'listed'; readonly names: readonly string[]; readonly pages: number }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

/** `acquire` / `renew` outcome: `acquired` means the caller holds `leaseId` for the next 60 seconds. */
export type LeaseResult =
  | { readonly kind: 'acquired'; readonly leaseId: LeaseId }
  | { readonly kind: 'conflict'; readonly status: 409 | 412; readonly errorCode: string }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

export type ReleaseResult =
  | { readonly kind: 'released' }
  | { readonly kind: 'conflict'; readonly status: 409 | 412; readonly errorCode: string }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

/** A body is produced fresh per attempt (a stream cannot be replayed after a transient failure). */
export type BlobBody =
  | { readonly kind: 'bytes'; readonly bytes: Uint8Array<ArrayBuffer> }
  | {
      readonly kind: 'stream'
      readonly bytes: number
      readonly open: () => ReadableStream<Uint8Array>
    }

export type SasCheck =
  | { readonly kind: 'accepted'; readonly sas: SasToken }
  | { readonly kind: 'rejected'; readonly reason: string }

/**
 * Accept a SAS token only when its signed permissions (`sp`) are a non-empty subset of `allowed` and include every
 * `required` letter: the sync's worker token must be write-only (`sp=cw`: no read, list or delete), so a leaked
 * token can neither read nor erase history.
 */
export function checkSasPermissions(raw: string, allowed: string, required: string): SasCheck {
  const token = raw.startsWith('?') ? raw.slice(1) : raw
  const params = new URLSearchParams(token)
  const sp = params.get('sp')
  if (!params.get('sig')) return { kind: 'rejected', reason: 'SAS token has no signature (sig)' }
  if (!sp) return { kind: 'rejected', reason: 'SAS token has no signed permissions (sp)' }
  const extra = [...sp].filter(ch => !allowed.includes(ch))
  if (extra.length > 0)
    return { kind: 'rejected', reason: `SAS grants sp=${sp}; only "${allowed}" allowed` }
  const missing = [...required].filter(ch => !sp.includes(ch))
  if (missing.length > 0)
    return { kind: 'rejected', reason: `SAS sp=${sp} lacks "${missing.join('')}"` }
  return { kind: 'accepted', sas: token as SasToken }
}

function blobUrl(container: BlobContainer, blobName: string, comp: string): string {
  const base = container.url.href.replace(/\/+$/, '')
  const path = blobName.split('/').map(encodeURIComponent).join('/')
  return `${base}/${path}?${comp ? `comp=${comp}&` : ''}${container.sas}`
}

const isTransient = (status: number): boolean => status === 408 || status === 429 || status >= 500

type Attempt =
  | { readonly kind: 'response'; readonly response: Response; readonly attempts: number }
  | BlobFailure

/** One REST call with exponential backoff on transient failures, bounded by the operator wall-clock deadline. */
async function send(
  container: BlobContainer,
  url: string,
  init: () => RequestInit,
): Promise<Attempt> {
  const deadline = Date.now() + container.retry.deadlineMs
  for (let attempt = 1; ; attempt += 1) {
    let failure: BlobFailure
    try {
      const response = await fetch(url, init())
      if (!isTransient(response.status)) return { kind: 'response', response, attempts: attempt }
      await response.body?.cancel()
      const errorCode = response.headers.get('x-ms-error-code') ?? 'transient'
      failure = { kind: 'http', status: response.status, errorCode, attempts: attempt }
    } catch (err) {
      failure = {
        kind: 'network',
        message: redactSas(String((err as Error)?.message ?? err)),
        attempts: attempt,
      }
    }
    const delay = Math.min(container.retry.baseDelayMs * 2 ** (attempt - 1), MAX_BACKOFF_DELAY_MS)
    if (Date.now() + delay > deadline) return failure
    await sleep(delay)
  }
}

const redactSas = (text: string): string => text.replace(/sig=[^&\s]+/g, 'sig=[redacted]')

function headers(extra: Record<string, string>): Headers {
  const h = new Headers({ 'x-ms-version': API_VERSION, 'x-ms-date': new Date().toUTCString() })
  for (const [k, v] of Object.entries(extra)) h.set(k, v)
  return h
}

async function httpFailure(response: Response, attempts: number): Promise<BlobFailure> {
  await response.body?.cancel()
  const errorCode = response.headers.get('x-ms-error-code') ?? `http_${response.status}`
  return { kind: 'http', status: response.status, errorCode, attempts }
}

const errorCodeOf = (response: Response): string =>
  response.headers.get('x-ms-error-code') ?? `http_${response.status}`

/** `Put Blob` as a BlockBlob. `createOnly` adds `If-None-Match: *` (an existing blob answers 409 / 412 conflict). */
export async function putBlob(
  container: BlobContainer,
  blobName: string,
  body: BlobBody,
  createOnly: boolean,
): Promise<PutBlobResult> {
  const size = body.kind === 'bytes' ? body.bytes.byteLength : body.bytes
  if (size > PUT_BLOB_MAX_BYTES) {
    return {
      kind: 'error',
      failure: { kind: 'too_large', bytes: size, limitBytes: PUT_BLOB_MAX_BYTES },
    }
  }
  const res = await send(container, blobUrl(container, blobName, ''), () => ({
    method: 'PUT',
    headers: headers({
      'x-ms-blob-type': 'BlockBlob',
      'content-length': String(size),
      'content-type': 'application/octet-stream',
      ...(createOnly ? { 'if-none-match': '*' } : {}),
    }),
    body: body.kind === 'bytes' ? body.bytes : body.open(),
    duplex: 'half',
  }))
  if (res.kind !== 'response') return { kind: 'error', failure: res }
  const { response, attempts } = res
  if (response.status === 201) {
    await response.body?.cancel()
    return { kind: 'stored', etag: response.headers.get('etag') ?? '' }
  }
  if (response.status === 409 || response.status === 412) {
    await response.body?.cancel()
    return { kind: 'conflict', status: response.status, errorCode: errorCodeOf(response) }
  }
  return { kind: 'error', failure: await httpFailure(response, attempts) }
}

/** `Get Blob` (needs a read-capable SAS; the write-only sync token cannot read). */
export async function getBlob(container: BlobContainer, blobName: string): Promise<GetBlobResult> {
  const res = await send(container, blobUrl(container, blobName, ''), () => ({
    method: 'GET',
    headers: headers({}),
  }))
  if (res.kind !== 'response') return { kind: 'error', failure: res }
  const { response, attempts } = res
  if (response.status === 200)
    return { kind: 'found', body: Buffer.from(await response.arrayBuffer()) }
  if (response.status === 404) {
    await response.body?.cancel()
    return { kind: 'not_found' }
  }
  return { kind: 'error', failure: await httpFailure(response, attempts) }
}

const XML_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
}

function decodeXmlText(raw: string): string | null {
  let bad = false
  const text = raw.replace(
    /&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);|&/g,
    (_m, ref: string | undefined) => {
      if (ref === undefined) bad = true
      else if (ref.startsWith('#x')) return String.fromCodePoint(Number.parseInt(ref.slice(2), 16))
      else if (ref.startsWith('#')) return String.fromCodePoint(Number.parseInt(ref.slice(1), 10))
      else if (XML_ENTITIES[ref] !== undefined) return XML_ENTITIES[ref]
      else bad = true
      return ''
    },
  )
  return bad ? null : text
}

type ListPage =
  | { readonly kind: 'page'; readonly names: string[]; readonly nextMarker: string }
  | { readonly kind: 'protocol'; readonly detail: string }

/**
 * One `EnumerationResults` page. Fails closed (protocol) on anything it cannot read exactly: a missing envelope, a
 * `<Blob>` without a plain `<Name>`, an `Encoded="true"` name, or an undecodable entity.
 */
function parseListPage(xml: string): ListPage {
  const protocol = (detail: string): ListPage => ({
    kind: 'protocol',
    detail: `List Blobs: ${detail}`,
  })
  if (!/<EnumerationResults[\s>]/.test(xml)) return protocol('response has no EnumerationResults')
  const names: string[] = []
  for (const blob of xml.matchAll(/<Blob>([\s\S]*?)<\/Blob>/g)) {
    const name = /<Name>([^<]*)<\/Name>/.exec(blob[1]!)
    const decoded = name ? decodeXmlText(name[1]!) : null
    if (decoded === null || decoded === '') return protocol('a Blob entry has no plain Name')
    names.push(decoded)
  }
  if (names.length !== (xml.match(/<Blob[\s>]/g) ?? []).length)
    return protocol('Blob entry count does not match its parsed names')
  const marker = /<NextMarker>([^<]*)<\/NextMarker>/.exec(xml)
  const nextMarker = marker ? decodeXmlText(marker[1]!) : ''
  if (nextMarker === null) return protocol('NextMarker is undecodable')
  return { kind: 'page', names, nextMarker }
}

/**
 * `List Blobs` under `prefix` (needs a list-capable SAS), following `NextMarker` until the last page. A marker that
 * repeats is a protocol failure (never an endless loop); any page failure fails the whole listing.
 */
export async function listBlobs(
  container: BlobContainer,
  prefix: string,
): Promise<ListBlobsResult> {
  const base = container.url.href.replace(/\/+$/, '')
  const names: string[] = []
  const seenMarkers = new Set<string>()
  let marker = ''
  for (let pages = 1; ; pages += 1) {
    const query = new URLSearchParams({ restype: 'container', comp: 'list', prefix })
    if (marker) query.set('marker', marker)
    const res = await send(container, `${base}?${query.toString()}&${container.sas}`, () => ({
      method: 'GET',
      headers: headers({}),
    }))
    if (res.kind !== 'response') return { kind: 'error', failure: res }
    if (res.response.status !== 200)
      return { kind: 'error', failure: await httpFailure(res.response, res.attempts) }
    const page = parseListPage(await res.response.text())
    if (page.kind === 'protocol')
      return { kind: 'error', failure: { kind: 'protocol', detail: page.detail } }
    names.push(...page.names)
    if (!page.nextMarker) return { kind: 'listed', names, pages }
    if (seenMarkers.has(page.nextMarker)) {
      const detail = 'List Blobs: NextMarker repeated (refusing an endless listing)'
      return { kind: 'error', failure: { kind: 'protocol', detail } }
    }
    seenMarkers.add(page.nextMarker)
    marker = page.nextMarker
  }
}

type LeaseAction =
  | { readonly action: 'acquire'; readonly proposedLeaseId: LeaseId }
  | { readonly action: 'renew'; readonly leaseId: LeaseId }
  | { readonly action: 'release'; readonly leaseId: LeaseId }

function leaseHeaders(op: LeaseAction): Headers {
  switch (op.action) {
    case 'acquire':
      return headers({
        'x-ms-lease-action': 'acquire',
        'x-ms-lease-duration': String(LEASE_DURATION_SECONDS),
        'x-ms-proposed-lease-id': op.proposedLeaseId,
        'content-length': '0',
      })
    case 'renew':
    case 'release':
      return headers({
        'x-ms-lease-action': op.action,
        'x-ms-lease-id': op.leaseId,
        'content-length': '0',
      })
    default:
      return assertNever(op)
  }
}

type LeaseCall =
  | { readonly kind: 'done'; readonly response: Response }
  | { readonly kind: 'conflict'; readonly status: 409 | 412; readonly errorCode: string }
  | { readonly kind: 'error'; readonly failure: BlobFailure }

async function leaseCall(
  container: BlobContainer,
  blobName: string,
  op: LeaseAction,
  okStatus: number,
): Promise<LeaseCall> {
  const res = await send(container, blobUrl(container, blobName, 'lease'), () => ({
    method: 'PUT',
    headers: leaseHeaders(op),
  }))
  if (res.kind !== 'response') return { kind: 'error', failure: res }
  const { response, attempts } = res
  if (response.status === okStatus) {
    await response.body?.cancel()
    return { kind: 'done', response }
  }
  if (response.status === 409 || response.status === 412) {
    await response.body?.cancel()
    return { kind: 'conflict', status: response.status, errorCode: errorCodeOf(response) }
  }
  return { kind: 'error', failure: await httpFailure(response, attempts) }
}

/** Acquire the 60-second lease with `proposedLeaseId`; a held lease answers `conflict` (split-brain refusal). */
export async function acquireLease(
  container: BlobContainer,
  blobName: string,
  proposedLeaseId: LeaseId,
): Promise<LeaseResult> {
  return leaseOutcome(
    await leaseCall(container, blobName, { action: 'acquire', proposedLeaseId }, 201),
    proposedLeaseId,
  )
}

/** Renew a lease we hold; a lost / foreign lease answers `conflict` and the caller must stop writing. */
export async function renewLease(
  container: BlobContainer,
  blobName: string,
  leaseId: LeaseId,
): Promise<LeaseResult> {
  return leaseOutcome(
    await leaseCall(container, blobName, { action: 'renew', leaseId }, 200),
    leaseId,
  )
}

export async function releaseLease(
  container: BlobContainer,
  blobName: string,
  leaseId: LeaseId,
): Promise<ReleaseResult> {
  const call = await leaseCall(container, blobName, { action: 'release', leaseId }, 200)
  return call.kind === 'done' ? { kind: 'released' } : call
}

function leaseOutcome(call: LeaseCall, expected: LeaseId): LeaseResult {
  switch (call.kind) {
    case 'done': {
      const granted = call.response.headers.get('x-ms-lease-id')
      // Fail closed: a 2xx that does not echo our lease id is not proof that we hold the lease.
      if (granted !== expected) {
        const detail = `lease ${call.response.status} did not echo the proposed / held lease id`
        return { kind: 'error', failure: { kind: 'protocol', detail } }
      }
      return { kind: 'acquired', leaseId: expected }
    }
    case 'conflict':
    case 'error':
      return call
    default:
      return assertNever(call)
  }
}

export function describeFailure(f: BlobFailure): string {
  switch (f.kind) {
    case 'http':
      return `HTTP ${f.status} ${f.errorCode} after ${f.attempts} attempt(s)`
    case 'network':
      return `network error after ${f.attempts} attempt(s): ${f.message}`
    case 'too_large':
      return `${f.bytes} bytes exceeds the single Put Blob limit of ${f.limitBytes} bytes`
    case 'protocol':
      return f.detail
    default:
      return assertNever(f)
  }
}

function assertNever(x: never): never {
  throw new Error(`azure-blob-client: unhandled variant ${JSON.stringify(x)}`)
}
