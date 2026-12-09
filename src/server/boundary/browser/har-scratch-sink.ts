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
 */
import { randomBytes } from 'node:crypto'
import { chmodSync, closeSync, fchmodSync, mkdirSync, openSync, writeSync } from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { SENSITIVE_HTTP_HEADER_RE } from '../../redact.ts'
import type { WireTapCapturedFrame } from './wire-tap.ts'

/** Counter emitted once per JSONL record written. */
export const HAR_SCRATCH_FRAMES_COUNTER = 'browser.har_scratch.frames_written'
/** Scratch subdirectory every browser visit artifact lands in. */
export const BROWSER_SCRATCH_SUBDIR = 'browser'
/** Replacement for the value of a credential-bearing header name. */
export const REDACTED_HEADER_VALUE = '[redacted]'

const SCRATCH_DIR_MODE = 0o755
/** Container workers run as a different uid than the host: artifacts stay world-readable, never writable. */
const SCRATCH_FILE_MODE = 0o644

/** Host scratch root + its container-visible twin (`/kovo-scratch/browser`). */
export interface BrowserScratchTarget {
  /** Host directory the visit files are written into (created on demand). */
  readonly dir: string
  /** Container-visible directory the returned paths are rendered under. */
  readonly containerDir: string
}

export interface BrowserScratchVisitOptions {
  /** Exact-value scrub (persona credential needles, wire-vault placeholders) applied to every string field. */
  readonly scrub: (text: string) => string
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

/** One JSONL line: the full redacted captured frame plus its capture timestamp. */
export interface HarScratchRecord {
  readonly ts: string
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly resourceType: string
  readonly persona: string | null
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly requestBodyTruncated: boolean
  readonly status: number
  readonly mediaType: string
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
  readonly responseBodyTruncated: boolean
  readonly frameworkRpc: boolean
}

export interface HarScratchSummary {
  /** Container-visible JSONL path. */
  readonly path: string
  readonly frames: number
}

export interface BrowserScratchVisit {
  readonly visitId: string
  /** WireTap capture sink (`onCapturedFrame`): appends one redacted JSONL record. Never throws into the page. */
  readonly onFrame: (frame: WireTapCapturedFrame) => void
  /** Persist one scrubbed DOM snapshot; returns its container-visible path. */
  writeDomSnapshot(stepIndex: number, html: string): string
  /** Close the JSONL file; rethrows the first write failure (fail closed). */
  close(): HarScratchSummary
  /** Release the file descriptor without reporting (error paths; no-op after {@link close}). */
  release(): void
}

function scrubHeaders(
  headers: Readonly<Record<string, string>>,
  scrub: (text: string) => string,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    out[lower] = SENSITIVE_HTTP_HEADER_RE.test(lower) ? REDACTED_HEADER_VALUE : scrub(value)
  }
  return out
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

/** Scratch target of an explore archive root: `<scratchDir>/browser`, cited under `<containerRoot>/browser`. */
export function browserScratchTargetOf(
  scratchDir: string,
  containerRoot: string,
): BrowserScratchTarget {
  return {
    dir: join(scratchDir, BROWSER_SCRATCH_SUBDIR),
    containerDir: posix.join(containerRoot, BROWSER_SCRATCH_SUBDIR),
  }
}

function mintVisitId(): string {
  return `v${Date.now().toString(36)}${randomBytes(4).toString('hex')}`
}

function createExclusive(path: string): number {
  // `wx`: a visit id collision fails closed instead of interleaving two visits in one file.
  const fd = openSync(path, 'wx', SCRATCH_FILE_MODE)
  fchmodSync(fd, SCRATCH_FILE_MODE)
  return fd
}

/** Open the visit's JSONL file (created empty, so a zero-frame visit still cites a real file). */
export function openBrowserScratchVisit(
  target: BrowserScratchTarget,
  options: BrowserScratchVisitOptions,
): BrowserScratchVisit {
  const firstCreated = mkdirSync(target.dir, { recursive: true, mode: SCRATCH_DIR_MODE })
  // `mkdir` modes are umask-masked: chmod the target and every ancestor this call created, so a host umask 027/077
  // never leaves `/kovo-scratch/browser` untraversable for the container uid 10001 reader.
  for (let dir = target.dir; ; dir = dirname(dir)) {
    chmodSync(dir, SCRATCH_DIR_MODE)
    if (firstCreated === undefined || dir.length <= firstCreated.length) break
  }
  const visitId = mintVisitId()
  const fileName = `${visitId}.jsonl`
  let fd: number | null = createExclusive(join(target.dir, fileName))
  let frames = 0
  let failure: unknown = null

  const release = (): void => {
    if (fd === null) return
    const open = fd
    fd = null
    closeSync(open)
  }

  return Object.freeze({
    visitId,
    release,
    onFrame(frame: WireTapCapturedFrame): void {
      if (fd === null || failure !== null) return
      try {
        writeSync(fd, `${JSON.stringify(harScratchRecord(frame, options.scrub))}\n`)
        frames += 1
        options.onCounter?.(HAR_SCRATCH_FRAMES_COUNTER)
      } catch (err) {
        failure = err
      }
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
    close(): HarScratchSummary {
      release()
      if (failure !== null) throw failure
      return { path: posix.join(target.containerDir, fileName), frames }
    },
  })
}
