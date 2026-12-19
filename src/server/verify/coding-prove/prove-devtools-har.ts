/**
 * Chrome DevTools HAR 1.2 projection of a `kovo-run` round's host-recorded exchanges (`layer: verify`, presentation
 * only — never a kernel input).
 *
 * One explore round `r<N>` with a scratch binding writes `<scratchDir>/rounds/r<N>/network.har` (cited at
 * `/kovo-scratch/rounds/r<N>/network.har`): every exchange the round recorded becomes one HAR `entries[]` row in host
 * record order, in the exact shape DevTools' "Save all as HAR" emits, so the model reads it back with `jq` the way any
 * engineer reads a DevTools export (`.log.entries[] | {url: .request.url, status: .response.status}`).
 *
 * Linkage: each entry's `_initiator` is the DevTools script initiator (0-based `lineNumber` / `columnNumber`) of the
 * `kovo.*` call that recorded it, and `_kovoCallsite` is its 1-based `script.ts:<line>` (`script.js:<line>` for a
 * plain-JS script), both read from the round's V8 call-site stamp (`scriptFrameOf`). A host-recorded exchange no
 * script call stamped carries `_initiator.type: 'other'` and no callsite.
 *
 * Scrubbing is fail-closed and round-wide: every string field passes the host mint scrub, then ONE exact matcher over
 * every credential value any exchange of the round carried (`compileSecretMatcher` scrubs each value's encoded
 * variants too — URL / double-URL, base64 / base64url, JSON-escaped, HTML-entity — so a cookie seen on exchange 1
 * never survives in another exchange's body or query), and credential-bearing header values are replaced wholesale
 * (`redactHeaders`). Per-entry wire timing is not recorded by the host: `time` / `timings` are `0` and the page
 * comment says so (never fabricated durations). A transport-clipped response body is marked `_kovoBodyTruncated`.
 * A response the broker held as raw binary bytes (`binaryCustody`) is archived losslessly the DevTools way: its
 * scrubbed bytes as `content.text` with `content.encoding: 'base64'` (never a U+FFFD text decode).
 */
import { join, posix } from 'node:path'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  RoundHarArtifact,
  RuntimeResponseBinaryCustody,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { compileSecretMatcher, redactHeaders, type NamedSecret } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { stripRoundScriptTypes } from './prove-round-source.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'

/** Round artifact subdirectory of the scratch root (`/kovo-scratch/rounds/r<N>/`). */
export const ROUND_ARTIFACTS_SUBDIR = 'rounds'
/** File name of the round's HAR inside its round directory. */
export const ROUND_HAR_FILE = 'network.har'
/** Counter emitted once per HAR written (delta = entries). */
const HAR_ENTRIES_COUNTER = 'coding_prove.round_har.entries_written'
const HAR_WRITE_FAILED_COUNTER = 'coding_prove.round_har.write_failed'
const HTTP_VERSION = 'HTTP/1.1'
const HAR_CREATOR = Object.freeze({ name: 'kovo', version: '1' })
const TIMING_COMMENT =
  'kovo host: per-entry wire timing is not recorded; entries are in host record order'

/** One host-recorded exchange as the HAR projection reads it (the explore round's recorded exchange is a superset). */
export interface HarSourceExchange {
  readonly exchangeId: string
  readonly actorPersona: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly responseBody: string
  readonly requestBody: string | undefined
  readonly origin?: string
  readonly requestHeaders?: NonNullable<HeaderBag>
  readonly responseHeaders?: NonNullable<HeaderBag>
  readonly bodyTruncated?: boolean
  /** Broker custody of a binary response's raw bytes (absent: `responseBody` is the exact wire text). */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
}

/**
 * The scrubbed raw bytes of a binary response: `text` (mint scrub + exact credential matcher) runs over a byte-exact
 * Latin-1 view of the custody bytes, so every untouched octet is written back verbatim (never a UTF-8 re-decode).
 */
export function scrubbedCustodyBytes(
  custody: RuntimeResponseBinaryCustody,
  text: (t: string) => string,
): Buffer {
  return Buffer.from(text(Buffer.from(custody.bodyBase64, 'base64').toString('latin1')), 'latin1')
}

/** The script dialect the round's callsites are labelled with: erasable TypeScript or plain JavaScript. */
export type ScriptSourceLabel = 'script.ts' | 'script.js'

export interface HarNameValue {
  readonly name: string
  readonly value: string
}

/** Chrome DevTools initiator of one entry: the recording `kovo.*` call frame, or a host-recorded exchange. */
export type HarInitiator =
  | {
      readonly type: 'script'
      readonly stack: {
        readonly callFrames: readonly {
          readonly functionName: string
          readonly scriptId: string
          readonly url: ScriptSourceLabel
          readonly lineNumber: number
          readonly columnNumber: number
        }[]
      }
    }
  | { readonly type: 'script'; readonly _kovoCallee: string }
  | { readonly type: 'other' }

export interface HarEntry {
  readonly pageref: string
  readonly startedDateTime: string
  readonly time: number
  readonly request: {
    readonly method: string
    readonly url: string
    readonly httpVersion: string
    readonly cookies: readonly HarNameValue[]
    readonly headers: readonly HarNameValue[]
    readonly queryString: readonly HarNameValue[]
    readonly postData?: { readonly mimeType: string; readonly text: string }
    readonly headersSize: number
    readonly bodySize: number
  }
  readonly response: {
    readonly status: number
    readonly statusText: string
    readonly httpVersion: string
    readonly cookies: readonly HarNameValue[]
    readonly headers: readonly HarNameValue[]
    readonly content: {
      readonly size: number
      readonly mimeType: string
      readonly text: string
      /** HAR 1.2: `text` is the base64 of the (scrubbed) raw bytes of a binary response. */
      readonly encoding?: 'base64'
      readonly _kovoBodyTruncated?: true
    }
    readonly redirectURL: string
    readonly headersSize: number
    readonly bodySize: number
  }
  readonly cache: Record<string, never>
  readonly timings: { readonly send: number; readonly wait: number; readonly receive: number }
  readonly _initiator: HarInitiator
  readonly _kovoCallsite?: string
  readonly _kovoExchangeId: string
  readonly _kovoPersona: string
}

export interface HarLog {
  readonly log: {
    readonly version: '1.2'
    readonly creator: { readonly name: string; readonly version: string }
    readonly pages: readonly {
      readonly startedDateTime: string
      readonly id: string
      readonly title: string
      readonly pageTimings: Record<string, never>
      readonly comment: string
    }[]
    readonly entries: readonly HarEntry[]
  }
}

/** Round-wide scrub custody: the host mint scrub plus every credential value the round's exchanges carried. */
export interface HarScrubCustody {
  readonly scrub: (text: string) => string
  readonly secrets: readonly NamedSecret[]
}

/**
 * `script.ts` when the host's annotation eraser changed the wrapped script (it carried TypeScript), else `script.js`.
 * Wraps exactly like the round compiler (`compileProveScript`) so a top-level `await` / `return` parses; text the
 * eraser cannot erase is compiled by V8 as JavaScript, so it is labelled `script.js`.
 */
export function scriptSourceLabelOf(source: string): ScriptSourceLabel {
  const wrapped = `(async () => {\n${source}\n})()`
  return stripRoundScriptTypes(wrapped) === wrapped ? 'script.js' : 'script.ts'
}

function headerCIOf(headers: NonNullable<HeaderBag> | undefined, name: string): string {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name) return v
  return ''
}

function initiatorOf(
  ex: HarSourceExchange,
  label: ScriptSourceLabel,
): Pick<HarEntry, '_initiator' | '_kovoCallsite'> {
  const frame = scriptFrameOf(ex)
  switch (frame.kind) {
    case 'script_call':
      return {
        _initiator: {
          type: 'script',
          stack: {
            callFrames: [
              {
                functionName: '',
                scriptId: '',
                url: label,
                lineNumber: frame.line - 1,
                columnNumber: frame.col - 1,
              },
            ],
          },
        },
        _kovoCallsite: `${label}:${frame.line}`,
      }
    case 'unattributed_frame':
      return { _initiator: { type: 'script', _kovoCallee: frame.callee } }
    case 'unstamped':
      return { _initiator: { type: 'other' } }
    default:
      return assertNever(frame, 'ScriptFrame')
  }
}

/** Build the HAR 1.2 document of a round's exchanges (pure: the caller supplies the wall clock and scrub custody). */
export function buildRoundHar(
  exchanges: readonly HarSourceExchange[],
  pageId: string,
  label: ScriptSourceLabel,
  custody: HarScrubCustody,
  startedDateTime: string,
): HarLog {
  const matcher =
    custody.secrets.length > 0 ? compileSecretMatcher(custody.secrets, { minLength: 4 }) : null
  const text = (t: string): string => {
    const minted = custody.scrub(t)
    return matcher ? matcher.redact(minted) : minted
  }
  const headers = (h: NonNullable<HeaderBag> | undefined): HarNameValue[] =>
    Object.entries(
      redactHeaders(
        Object.fromEntries(Object.entries(h ?? {}).map(([k, v]) => [k, text(String(v))])),
        custody.secrets,
      ),
    ).map(([name, value]) => ({ name, value }))
  const entries = exchanges.map((ex): HarEntry => {
    const url = text(`${ex.origin ?? ''}${ex.pathAndQuery}`)
    let queryString: HarNameValue[] = []
    try {
      queryString = [...new URL(url, 'http://kovo.invalid').searchParams].map(([name, value]) => ({
        name,
        value,
      }))
    } catch {
      // An unparseable recorded target keeps its verbatim (scrubbed) `url`; it has no decodable query pairs.
      queryString = []
    }
    const requestText = ex.requestBody === undefined ? undefined : text(ex.requestBody)
    const custody = ex.binaryCustody
    const rawBytes = custody === undefined ? null : scrubbedCustodyBytes(custody, text)
    const responseText = rawBytes === null ? text(ex.responseBody) : rawBytes.toString('base64')
    const responseBytes =
      custody === undefined
        ? Buffer.byteLength(ex.responseBody, 'utf8')
        : Buffer.byteLength(custody.bodyBase64, 'base64')
    return {
      pageref: pageId,
      startedDateTime,
      time: 0,
      request: {
        method: ex.method,
        url,
        httpVersion: HTTP_VERSION,
        cookies: [],
        headers: headers(ex.requestHeaders),
        queryString,
        ...(requestText !== undefined
          ? {
              postData: {
                mimeType: headerCIOf(ex.requestHeaders, 'content-type'),
                text: requestText,
              },
            }
          : {}),
        headersSize: -1,
        bodySize: ex.requestBody === undefined ? 0 : Buffer.byteLength(ex.requestBody, 'utf8'),
      },
      response: {
        status: ex.status,
        statusText: '',
        httpVersion: HTTP_VERSION,
        cookies: [],
        headers: headers(ex.responseHeaders),
        content: {
          size: responseBytes,
          mimeType: headerCIOf(ex.responseHeaders, 'content-type'),
          text: responseText,
          ...(rawBytes === null ? {} : { encoding: 'base64' as const }),
          ...(ex.bodyTruncated === true || custody?.truncated === true
            ? { _kovoBodyTruncated: true as const }
            : {}),
        },
        redirectURL: text(headerCIOf(ex.responseHeaders, 'location')),
        headersSize: -1,
        bodySize: responseBytes,
      },
      cache: {},
      timings: { send: 0, wait: 0, receive: 0 },
      ...initiatorOf(ex, label),
      _kovoExchangeId: ex.exchangeId,
      _kovoPersona: ex.actorPersona,
    }
  })
  return {
    log: {
      version: '1.2',
      creator: HAR_CREATOR,
      pages: [
        { startedDateTime, id: pageId, title: pageId, pageTimings: {}, comment: TIMING_COMMENT },
      ],
      entries,
    },
  }
}

/** Where a round's artifacts live: host scratch root, its container mount, and the round id (`r<N>`). */
export interface RoundArtifactTarget {
  readonly scratchDir: string
  readonly containerRoot: string
  readonly runTag: string
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** Write `<scratchDir>/rounds/<runTag>/network.har` atomically; a write failure is surfaced, never swallowed. */
export function writeRoundHarArtifact(
  exchanges: readonly HarSourceExchange[],
  source: string,
  custody: HarScrubCustody,
  target: RoundArtifactTarget,
): RoundHarArtifact {
  const har = buildRoundHar(
    exchanges,
    target.runTag,
    scriptSourceLabelOf(source),
    custody,
    new Date().toISOString(),
  )
  try {
    const dir = join(target.scratchDir, ROUND_ARTIFACTS_SUBDIR, target.runTag)
    mkdirShared(dir)
    writeFileAtomic(
      join(dir, ROUND_HAR_FILE),
      `${JSON.stringify(har, null, 2)}\n`,
      SHARED_FILE_MODE,
    )
  } catch (err) {
    target.onCounter?.(HAR_WRITE_FAILED_COUNTER)
    const code = (err as { code?: unknown } | null)?.code
    return { kind: 'write_failed', code: typeof code === 'string' ? code : 'har_write_failed' }
  }
  target.onCounter?.(HAR_ENTRIES_COUNTER, har.log.entries.length)
  return {
    kind: 'written',
    path: posix.join(target.containerRoot, ROUND_ARTIFACTS_SUBDIR, target.runTag, ROUND_HAR_FILE),
    entries: har.log.entries.length,
  }
}
