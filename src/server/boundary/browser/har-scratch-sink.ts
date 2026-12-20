/**
 * Lossless per-visit browser network evidence on scratch (`layer: boundary`).
 *
 * One rendered `kovo.browser` visit / session opens ONE {@link BrowserScratchVisit}: every operation-bearing
 * {@link WireTapCapturedFrame} the WireTap captured (any status, 4xx/5xx included, with its request body) becomes
 * exactly ONE newline-delimited JSON record in `<scratchDir>/browser/<visitId>.jsonl`, and every requested DOM
 * snapshot becomes `<scratchDir>/browser/<visitId>.dom-<step>.html`. Agents read them back with `rg` / `jq` at the
 * container-visible path (`/kovo-scratch/browser/...`); nothing is summarized or reshaped.
 *
 * Redaction is fail-closed and layered on top of the WireTap's own scrub: values of credential-bearing header names
 * (`SENSITIVE_HTTP_HEADER_RE`) are replaced wholesale, and every string field passes the caller's exact-value scrub
 * (persona credential needles + wire-vault placeholders) before a byte reaches disk. A write failure is never
 * swallowed: it is held and rethrown by {@link BrowserScratchVisit.close}, so a visit never reports a partial file
 * as complete.
 *
 * Every frame is also appended to the RUN-SHARED wire index (`<shared>/wire-index.jsonl`, cited at
 * `/kovo-shared/wire-index.jsonl`, one file for the Coordinator and every worker): one line per observed browser
 * request carrying its codec-decoded operation identity (`wireTemplateIdentity`, so `POST /page#next-action:<id>` /
 * `POST /graphql#gql:…` never collapse into a bare `POST /page`), every request header with its value — credential-
 * bearing names (`SENSITIVE_HTTP_HEADER_RE`) strictly `[redacted]`, every other value exact-scrubbed then heuristically
 * `redact()`ed, so tenant selectors like `x-team-id: 42` survive — and the scrubbed request-body template, plus a
 * `visit` + `line` back-reference to the lossless per-visit record (`browser.wiretap_ops_indexed`). The same template
 * rides the visit's `RuntimeBrowserExchange` projection.
 *
 * Closing a visit writes its join sidecar `<visitId>.meta.json` ({@link HarVisitMeta}) atomically (temp file +
 * `rename`), so `visitId <-> exchangeId` joins against `broker_exchanges` never parse a half-written file and the
 * JSONL stays strictly one captured frame per line.
 */
import { randomBytes } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import { dirname, join, posix } from 'node:path'
import type { RuntimeBrowserRequestBody } from '../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_DIR_MODE,
  SHARED_FILE_MODE,
} from '../../core/scratch/shared-plane-files.ts'
import { wireTemplateIdentity } from '../../protocol/operation-key.ts'
import { canonicalArgShape, decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { redact, SENSITIVE_HTTP_HEADER_RE } from '../../redact.ts'
import type { WireTapCapturedFrame } from './wire-tap.ts'

/** Counter emitted once per JSONL record written. */
export const HAR_SCRATCH_FRAMES_COUNTER = 'browser.har_scratch.frames_written'
/** Scratch subdirectory every browser visit artifact lands in. */
export const BROWSER_SCRATCH_SUBDIR = 'browser'
/** Replacement for the value of a credential-bearing header name. */
export const REDACTED_HEADER_VALUE = '[redacted]'
/** Counter emitted once per shared wire-index line written. */
export const WIRETAP_OPS_INDEXED_COUNTER = 'browser.wiretap_ops_indexed'
/** File name of the run-shared append-only wire index (`<shared>/wire-index.jsonl`). */
export const WIRE_INDEX_FILE = 'wire-index.jsonl'

/** Host scratch root + its container-visible twin (`/kovo-scratch/browser`), plus the run-shared plane. */
export interface BrowserScratchTarget {
  /** Host directory the visit files are written into (created on demand). */
  readonly dir: string
  /** Container-visible directory the returned paths are rendered under. */
  readonly containerDir: string
  /** Run-shared plane (`/kovo-shared`) whose `wire-index.jsonl` every frame's request template is appended to. */
  readonly shared: { readonly dir: string; readonly containerDir: string }
}

export interface BrowserScratchVisitOptions {
  /** Exact-value scrub (persona credential needles, wire-vault placeholders) applied to every string field. */
  readonly scrub: (text: string) => string
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

declare const scratchScrubbedHeadersBrand: unique symbol

/**
 * A scratch-bound header plane: lowercased names, every credential-bearing name (`SENSITIVE_HTTP_HEADER_RE`) carries
 * exactly {@link REDACTED_HEADER_VALUE}, every other value passed the caller's exact-value scrub. Minted only by this
 * module's single redaction loop, so a raw WireTap / wire bag can never be written to `/kovo-scratch` or the shared
 * wire index (nor ride a `RuntimeBrowserExchange` template) as if it were scrubbed.
 */
export type ScratchScrubbedHeaders = Readonly<Record<string, string>> & {
  readonly [scratchScrubbedHeadersBrand]: true
}

/** One JSONL line: the full redacted captured frame plus its capture timestamp. */
export interface HarScratchRecord {
  readonly ts: string
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly resourceType: string
  readonly persona: string | null
  readonly requestHeaders: ScratchScrubbedHeaders
  readonly requestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly mediaType: string
  readonly responseHeaders: ScratchScrubbedHeaders
  readonly responseBody: string | null
  readonly responseBodyTruncated: boolean
  readonly frameworkRpc: boolean
}

/** The `<visitId>.meta.json` join sidecar: the visit's JSONL and the host ids of every exchange it brokered. */
export interface HarVisitMeta {
  readonly visitId: string
  /** Container-visible per-visit JSONL path (`<visitId>.jsonl`). */
  readonly har: string
  readonly frames: number
  /** Host `broker_exchanges` ids recorded during the visit, in record order. */
  readonly exchangeIds: readonly string[]
}

export interface HarScratchSummary {
  /** Container-visible JSONL path. */
  readonly path: string
  readonly frames: number
  /** Container-visible run-shared wire index every frame of the visit was appended to. */
  readonly wireIndex: string
}

/** Scrubbed request template of one captured frame (wire index line + `RuntimeBrowserExchange` projection). */
export interface WireRequestTemplate {
  /** `wireTemplateIdentity` of the codec-decoded request (`METHOD path[#<protocol opId>]`). */
  readonly operationKey: string
  readonly transport: string
  readonly requestHeaders: ScratchScrubbedHeaders
  /** Absent for a bodiless request. */
  readonly requestBody?: RuntimeBrowserRequestBody
}

/** One shared wire-index line: the request template plus a back-reference to the lossless per-visit record. */
export interface WireIndexRecord extends WireRequestTemplate {
  readonly ts: string
  readonly persona: string | null
  readonly method: string
  readonly url: string
  readonly status: number
  /** Container-visible per-visit JSONL path and the 1-based line of this frame's full record in it. */
  readonly visit: string
  readonly line: number
}

export interface BrowserScratchVisit {
  readonly visitId: string
  /** WireTap capture sink (`onCapturedFrame`): appends one redacted JSONL record. Never throws into the page. */
  readonly onFrame: (frame: WireTapCapturedFrame) => void
  /** Persist one scrubbed DOM snapshot; returns its container-visible path. */
  writeDomSnapshot(stepIndex: number, html: string): string
  /**
   * The scrubbed request template of the next not-yet-taken captured frame with this method + scrubbed url (FIFO, so
   * repeated multiplexed calls on one URL pair in capture order); `undefined` when no frame was captured for it.
   */
  takeRequestTemplate(method: string, scrubbedUrl: string): WireRequestTemplate | undefined
  /**
   * Close the JSONL file and atomically write the `<visitId>.meta.json` join sidecar naming the visit's recorded
   * exchange ids; rethrows the first write failure (fail closed, no sidecar for a failed visit).
   */
  close(exchangeIds: readonly string[]): HarScratchSummary
  /** Release the file descriptor without reporting (error paths; no-op after {@link close}). */
  release(): void
}

function scrubHeaders(
  headers: Readonly<Record<string, string>>,
  scrub: (text: string) => string,
): ScratchScrubbedHeaders {
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    out[lower] = SENSITIVE_HTTP_HEADER_RE.test(lower) ? REDACTED_HEADER_VALUE : scrub(value)
  }
  return Object.freeze(out) as ScratchScrubbedHeaders
}

/**
 * Every header with its value, fail closed: a credential-bearing name (`SENSITIVE_HTTP_HEADER_RE`) is strictly
 * `[redacted]`; every other value passes the exact persona-secret scrub, then the heuristic `redact()`, so a secret
 * smuggled into a non-credential header name still never persists while tenant / org / workspace selectors survive.
 * One redaction loop ({@link scrubHeaders}) owns both the HAR record and the template paths.
 */
function templateHeaders(
  headers: Readonly<Record<string, string>>,
  scrub: (text: string) => string,
): ScratchScrubbedHeaders {
  return scrubHeaders(headers, v => redact(scrub(v)))
}

/**
 * The scrubbed request template of one captured frame. The operation is decoded by the shared protocol codec stack
 * (`decodeProtocolRequest`) over the already-scrubbed template headers + body, so no raw secret can reach the key.
 */
export function wireRequestTemplate(
  frame: WireTapCapturedFrame,
  scrub: (text: string) => string,
): WireRequestTemplate {
  const requestHeaders = templateHeaders(frame.requestHeaders, scrub)
  const url = scrub(frame.url)
  const path = url.startsWith(frame.origin) ? url.slice(frame.origin.length) || '/' : url
  const preview = frame.requestBody === null ? null : redact(scrub(frame.requestBody))
  const decoded = decodeProtocolRequest({
    origin: frame.origin,
    method: frame.method,
    path,
    headers: requestHeaders,
    ...(preview !== null ? { body: preview } : {}),
  })
  const operationKey = wireTemplateIdentity({
    method: decoded.key.method,
    pathTemplate: decoded.key.pathTemplate,
    opId: decoded.opId,
  })
  const requestBody: RuntimeBrowserRequestBody | null =
    preview === null
      ? null
      : {
          mediaType: (requestHeaders['content-type'] ?? '').split(';', 1)[0]!.trim().toLowerCase(),
          shape: canonicalArgShape(decoded.args),
          preview,
          truncated: frame.requestBodyTruncated,
        }
  return {
    operationKey: scrub(operationKey),
    transport: decoded.transport,
    requestHeaders,
    ...(requestBody ? { requestBody } : {}),
  }
}

/** The redacted on-disk record of one captured frame. */
export function harScratchRecord(
  frame: WireTapCapturedFrame,
  scrub: (text: string) => string,
): HarScratchRecord {
  return {
    ts: frame.capturedAt,
    method: frame.method,
    url: scrub(frame.url),
    origin: frame.origin,
    resourceType: frame.resourceType,
    persona: frame.persona,
    requestHeaders: scrubHeaders(frame.requestHeaders, scrub),
    requestBody: frame.requestBody === null ? null : scrub(frame.requestBody),
    requestBodyTruncated: frame.requestBodyTruncated,
    status: frame.status,
    mediaType: frame.mediaType,
    responseHeaders: scrubHeaders(frame.responseHeaders, scrub),
    responseBody: frame.responseBody === null ? null : scrub(frame.responseBody),
    responseBodyTruncated: frame.responseBodyTruncated,
    frameworkRpc: frame.frameworkRpc,
  }
}

/**
 * Scratch target of an explore archive root: `<scratchDir>/browser`, cited under `<containerRoot>/browser`; the wire
 * index lands in the run-shared plane `shared`.
 */
export function browserScratchTargetOf(
  scratchDir: string,
  containerRoot: string,
  shared: BrowserScratchTarget['shared'],
): BrowserScratchTarget {
  return {
    dir: join(scratchDir, BROWSER_SCRATCH_SUBDIR),
    containerDir: posix.join(containerRoot, BROWSER_SCRATCH_SUBDIR),
    shared,
  }
}

function mintVisitId(): string {
  return `v${Date.now().toString(36)}${randomBytes(4).toString('hex')}`
}

function widenCreatedDirs(target: string, firstCreated: string | undefined): void {
  // `mkdir` modes are umask-masked: chmod the target and every ancestor this call created, so a host umask 027/077
  // never leaves a scratch dir untraversable for the container uid 10001 reader.
  for (let dir = target; ; dir = dirname(dir)) {
    chmodSync(dir, SHARED_DIR_MODE)
    if (firstCreated === undefined || dir.length <= firstCreated.length) break
  }
}

/**
 * Open the run-shared append-only wire index (created world-readable on first use; every write is one `O_APPEND` line,
 * so concurrent workers never interleave a record). A pre-existing plane root keeps its private mount mode.
 */
function openWireIndex(dir: string): number {
  mkdirShared(dir)
  const path = join(dir, WIRE_INDEX_FILE)
  const append = constants.O_WRONLY | constants.O_APPEND
  try {
    const fd = openSync(path, append | constants.O_CREAT | constants.O_EXCL, SHARED_FILE_MODE)
    fchmodSync(fd, SHARED_FILE_MODE)
    return fd
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    return openSync(path, append)
  }
}

/** Close each non-null fd independently; every close error is collected, none is swallowed or short-circuits. */
function closeEach(handles: readonly (number | null)[]): unknown[] {
  const errors: unknown[] = []
  for (const handle of handles) {
    if (handle === null) continue
    try {
      closeSync(handle)
    } catch (err) {
      errors.push(err)
    }
  }
  return errors
}

function closeFailure(errors: readonly unknown[]): unknown {
  return errors.length === 1
    ? errors[0]
    : new AggregateError(errors, 'browser scratch: closing descriptors failed')
}

/** The primary failure wins; secondary close errors ride its `cause` (an existing cause is kept alongside them). */
function withCloseErrors(primary: unknown, errors: readonly unknown[]): unknown {
  if (errors.length === 0) return primary
  if (!(primary instanceof Error))
    return new AggregateError([primary, ...errors], 'browser scratch: visit failed')
  const secondary = primary.cause === undefined ? errors : [primary.cause, ...errors]
  primary.cause = closeFailure(secondary)
  return primary
}

function createExclusive(path: string): number {
  // `wx`: a visit id collision fails closed instead of interleaving two visits in one file.
  const fd = openSync(path, 'wx', SHARED_FILE_MODE)
  fchmodSync(fd, SHARED_FILE_MODE)
  return fd
}

/** Write `<visitId>.meta.json` via an exclusive temp file + `rename`: readers see the whole sidecar or none. */
function writeVisitMeta(dir: string, meta: HarVisitMeta): void {
  const finalPath = join(dir, `${meta.visitId}.meta.json`)
  const tmpPath = `${finalPath}.${randomBytes(4).toString('hex')}.tmp`
  const fd = createExclusive(tmpPath)
  try {
    try {
      writeSync(fd, `${JSON.stringify(meta)}\n`)
    } finally {
      closeSync(fd)
    }
    renameSync(tmpPath, finalPath)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch (cleanup) {
      if ((cleanup as NodeJS.ErrnoException).code !== 'ENOENT')
        throw withCloseErrors(err, [cleanup])
    }
    throw err
  }
}

/** Open the visit's JSONL file (created empty, so a zero-frame visit still cites a real file). */
export function openBrowserScratchVisit(
  target: BrowserScratchTarget,
  options: BrowserScratchVisitOptions,
): BrowserScratchVisit {
  widenCreatedDirs(target.dir, mkdirSync(target.dir, { recursive: true, mode: SHARED_DIR_MODE }))
  const visitId = mintVisitId()
  const fileName = `${visitId}.jsonl`
  const visitPath = posix.join(target.containerDir, fileName)
  const indexPath = posix.join(target.shared.containerDir, WIRE_INDEX_FILE)
  let fd: number | null = createExclusive(join(target.dir, fileName))
  let indexFd: number | null = null
  try {
    indexFd = openWireIndex(target.shared.dir)
  } catch (err) {
    throw withCloseErrors(err, closeEach([fd]))
  }
  let frames = 0
  let failure: unknown = null
  // Per-visit FIFO of captured request templates keyed by `METHOD scrubbedUrl`; dropped with the visit object.
  const templates = new Map<string, WireRequestTemplate[]>()

  /** Close every still-open handle (each in its own `try`, so one EBADF never leaks the other); returns the errors. */
  const closeAll = (): unknown[] => {
    const open = [fd, indexFd]
    fd = null
    indexFd = null
    return closeEach(open)
  }
  const release = (): void => {
    const errors = closeAll()
    if (errors.length > 0) throw closeFailure(errors)
  }

  return Object.freeze({
    visitId,
    release,
    onFrame(frame: WireTapCapturedFrame): void {
      if (fd === null || indexFd === null || failure !== null) return
      try {
        const record = harScratchRecord(frame, options.scrub)
        writeSync(fd, `${JSON.stringify(record)}\n`)
        frames += 1
        options.onCounter?.(HAR_SCRATCH_FRAMES_COUNTER)
        const template = wireRequestTemplate(frame, options.scrub)
        const key = `${record.method} ${record.url}`
        templates.set(key, [...(templates.get(key) ?? []), template])
        const line: WireIndexRecord = {
          ts: record.ts,
          persona: record.persona,
          method: record.method,
          url: record.url,
          status: record.status,
          ...template,
          visit: visitPath,
          line: frames,
        }
        writeSync(indexFd, `${JSON.stringify(line)}\n`)
        options.onCounter?.(WIRETAP_OPS_INDEXED_COUNTER)
      } catch (err) {
        failure = err
      }
    },
    takeRequestTemplate(method: string, scrubbedUrl: string): WireRequestTemplate | undefined {
      return templates.get(`${method} ${scrubbedUrl}`)?.shift()
    },
    writeDomSnapshot(stepIndex: number, html: string): string {
      const name = `${visitId}.dom-${stepIndex}.html`
      const snapshotFd = createExclusive(join(target.dir, name))
      try {
        writeSync(snapshotFd, options.scrub(html))
      } finally {
        closeSync(snapshotFd)
      }
      return posix.join(target.containerDir, name)
    },
    close(exchangeIds: readonly string[]): HarScratchSummary {
      const errors = closeAll()
      if (failure !== null) throw withCloseErrors(failure, errors)
      if (errors.length > 0) throw closeFailure(errors)
      writeVisitMeta(target.dir, { visitId, har: visitPath, frames, exchangeIds: [...exchangeIds] })
      return { path: visitPath, frames, wireIndex: indexPath }
    },
  })
}
