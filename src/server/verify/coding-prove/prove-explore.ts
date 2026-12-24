/**
 * Script compilation, error diagnostics and explore-mode projections for `CodingProveHost` (`layer: verify`).
 *
 *   - `compileProveScript`: wraps a script in the async IIFE the sandbox runs (TS annotations erased in place,
 *     `stripRoundScriptTypes`). Explore mode also accepts a 1-line expression whose value is the round's return
 *     value (`await kovo.http('anon', 'GET /api/health')`). Script line 1 is wrapper line 2 (`PROVE_SCRIPT_LINE_OFFSET`).
 *   - `describeProveScriptError`: name / message / script line (wrapper-offset adjusted) of a compile or runtime
 *     error, read structurally from the (possibly cross-realm) error, plus a structured `reasonCode` when the host
 *     raised it (broker refusal, sandbox misuse, body shaping).
 *   - `projectExploreText` / `summarizeExploreExchange`: bounded, host-realm JSON projections of what the script
 *     returned (formatted inside the realm, under the watchdog) and of every exchange it made. Explore mode never settles and never emits findings.
 *   - `runExploreRound`: drives one explore round (`kovo.round === 0`) the host opened with an isolated,
 *     unverifiable mint oracle and zero custody stamps; per-hop route-family leases are taken by the host's
 *     dispatcher, so concurrent explore reads never serialize behind an origin-wide lease.
 *   - Exchange archive: with an explore scratch dir, every exchange is written UNTRUNCATED (up to the physical
 *     `archiveBodyBytes` bound, clips marked `bodyTruncated`) and exact-scrubbed to `<scratch>/exchanges/`, so the
 *     inline `previewBytes` preview is no longer the only view of a large body.
 *   - `openExploreState` / `createProveSnapshotState`: explore rounds persist `kovo.state` (`<scratch>/state.json`);
 *     a `--prove` round reads a frozen snapshot of it (taken once, before Round 1) and its `set` / `del` stay
 *     round-local (discarded with the round), so both rounds start identical and proofs stay pure.
 */
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { type Context, Script } from 'node:vm'
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  compileSecretMatcher,
  type NamedSecret,
  redactHeaders,
  redactSignedUrlQueryParams,
} from '../../redact.ts'
import type {
  RuntimeBrowserExchange,
  ExploreScriptErrorInfo,
  ExploreScriptExchange,
  ExploreScriptInput,
  ExploreScriptOutcome,
  PageBundleArchive,
  ProofCleanupWarning,
  ProofScriptErrorClass,
  RuntimeResponseBinaryCustody,
} from '../../core/ports/kovo-scan-runtime.ts'
import { formatProveValue } from './prove-console.ts'
import { stripRoundScriptTypes } from './prove-round-source.ts'
import { scrubbedCustodyBytes, writeRoundHarArtifact } from './prove-devtools-har.ts'
import { bodyDigestOf } from './prove-http-body.ts'
import { exploreWirePathOf } from './prove-explore-path.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import {
  closeAndDrainScope,
  isProveTimeoutError,
  runDeferredCleanups,
  runRoundScriptWithTimeout,
} from './prove-round-lifecycle.ts'
import { roundTimeoutHintOf } from './prove-transport-error.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import { openPageBundleArchive } from './prove-shared-plane.ts'
import { isCanonicalHttpOrigin } from '../../boundary/browser/port.ts'
import {
  cookieHeaderPairs,
  urlDecodedCookieValue,
} from '../../boundary/custody/vault-secret-needles.ts'
import {
  browserScratchTargetOf,
  type BrowserScratchTarget,
} from '../../boundary/browser/har-scratch-sink.ts'
import {
  createProveBrowserApi,
  type CreateProveBrowserApiOptions,
  type ProveBrowserApi,
} from './prove-browser.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import { type PersonaMetadata, personaMetadataView } from './prove-persona-metadata-view.ts'
import {
  createProveSnapshotState,
  openExploreState,
  type KovoExploreState,
} from './prove-explore-state.ts'
import type { ProveBrowserBinding } from './prove-host-core.ts'
import type { ProveRoundQuiesceOf } from './prove-round-quiesce.ts'
import { assertNever } from '../../run-status.ts'
import type { VmRejectionScope } from './vm-rejection-scope.ts'
import { redirectLocationTemplateOf } from '../../core/http/redirect-location.ts'
import { redirectCanaryOriginOf } from './prove-explore-redirect-canary.ts'
import {
  foreignCanaryHitsOf,
  GRANT_SEED_FOREIGN_HIT_COUNTER,
  grantSeedHitCountOf,
  type OwnedPersonaCanary,
} from './prove-explore-foreign-canary.ts'
import { NO_AUTO_SETTLE } from '../../core/ports/explore-auto-settle.ts'
import { refusedExploreOutcome } from './prove-explore-refused.ts'
import { exploreLogScratchOf, type ProveLogsPort, type ProveLogScratch } from './prove-logs.ts'

/** Wrapper lines that precede the script's first line (`(async () => {` / `(async () => (`). */
export const PROVE_SCRIPT_LINE_OFFSET = 1

/** Explore-mode shapes are the runtime port's (`kernel.runExploreScript`); local aliases keep host call sites short. */
export type ProveExploreInput = ExploreScriptInput
/** Where one archived exchange landed (container-relative path; digest / size of the on-disk scrubbed body). */
export interface ExploreExchangeArchiveRef {
  readonly artifact: string
  readonly meta: string
  readonly contentType: string
  readonly bodyBytes: number
  readonly bodyDigest: string
  readonly bodyTruncated: boolean
}

/** The port's exchange summary plus its archive ref (or the errno-style code of a failed archive write). */
export type ProveExploreExchange = ExploreScriptExchange & {
  readonly archive?: ExploreExchangeArchiveRef
  readonly archiveError?: string
}
export type ProveScriptErrorInfo = ExploreScriptErrorInfo
export type ProveExploreOutcome = ExploreScriptOutcome

export interface CompiledProveScript {
  readonly script: Script
  /** True when the source compiled as a single expression whose value is the return value. */
  readonly expression: boolean
}

/**
 * Compile `source` for one sandbox round. `allowExpression` (explore mode) first tries the 1-liner expression form
 * (a single trailing `;` tolerated), then the statement body; a statement-body `SyntaxError` is thrown as-is.
 */
export function compileProveScript(
  source: string,
  filename: string,
  allowExpression: boolean,
): CompiledProveScript {
  if (allowExpression) {
    const expr = source.trim().replace(/;\s*$/, '')
    if (expr.length > 0) {
      try {
        return {
          script: new Script(stripRoundScriptTypes(`(async () => (\n${expr}\n))()`), { filename }),
          expression: true,
        }
      } catch {
        // Not a single expression: compile as a statement body below (its SyntaxError is the real one).
      }
    }
  }
  const body = stripRoundScriptTypes(`(async () => {\n${source}\n})()`)
  return { script: new Script(body, { filename }), expression: false }
}

function readString(rec: unknown, key: string): string | undefined {
  try {
    const val = rec !== null && typeof rec === 'object' ? Reflect.get(rec, key) : undefined
    return typeof val === 'string' ? val : undefined
  } catch {
    return undefined
  }
}

/** 1-based script line of `err` inside `filename` (compile or runtime frame), offset-adjusted for the wrapper. */
export function scriptLineOf(err: unknown, filename: string): number | undefined {
  const stack = readString(err, 'stack')
  if (!stack) return undefined
  for (const line of stack.split('\n')) {
    const at = line.indexOf(`${filename}:`)
    if (at === -1) continue
    const digits = /^(\d+)/.exec(line.substring(at + filename.length + 1))
    if (!digits) continue
    const scriptLine = Number(digits[1]) - PROVE_SCRIPT_LINE_OFFSET
    return scriptLine >= 1 ? scriptLine : undefined
  }
  return undefined
}

/**
 * Structured diagnostics for a compile / runtime / host-raised error. `errorClass` and `reasonCode` are supplied by
 * the host's own classification (typed host errors), never inferred from message text.
 */
export function describeProveScriptError(
  err: unknown,
  filename: string,
  errorClass: ProofScriptErrorClass,
  reasonCode?: string,
): ProveScriptErrorInfo {
  const name = readString(err, 'name') ?? (err === null ? 'null' : typeof err)
  const message = readString(err, 'message') ?? formatProveValue(err)
  const line = scriptLineOf(err, filename)
  return {
    name,
    message: clipUtf8(message, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text,
    ...(line !== undefined ? { line } : {}),
    errorClass,
    ...(reasonCode !== undefined ? { reasonCode } : {}),
  }
}

/** Verdict-hint suffix naming the failing script line (`at script line N`). */
export function lineSuffixOf(err: unknown, filename: string): string {
  const line = scriptLineOf(err, filename)
  return line === undefined ? '' : ` (at script line ${line})`
}

/**
 * Host-realm JSON projection of a script return value's JSON text (formatted by {@link readSettledInRealm}), bounded
 * by `returnValueBytes`. An oversized value comes back as its clipped JSON text (marked) instead of a structure.
 */
function projectExploreText(text: string | undefined, onClipped: () => void): unknown {
  if (text === undefined) return undefined
  const clipped = clipUtf8(text, PROVE_SCRIPT_IO_BUDGETS.returnValueBytes)
  if (clipped.clippedBytes > 0) {
    onClipped()
    return `${clipped.text}… [+${clipped.clippedBytes} bytes]`
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    return text
  }
}

/** A settled script outcome read inside the realm (host strings only): its value's JSON text, or its failure. */
type SettledRead = { readonly text: string | undefined } | { readonly error: ProveScriptErrorInfo }
const UNREAD: SettledRead = {
  error: {
    name: 'Error',
    message: roundTimeoutHintOf(
      'the returned / thrown value did not format (getter, toJSON, proxy trap) in timeoutMs',
    ),
    errorClass: 'sandbox_timeout',
    reasonCode: 'sandbox_timeout',
  },
}

/** JSON text of a script return value (`undefined` stays absent); runs script getters / `toJSON`: realm jobs only. */
function valueTextOf(v: unknown): string | undefined {
  return v === undefined ? v : typeof v === 'string' ? JSON.stringify(v) : formatProveValue(v)
}

/**
 * Run `read` (host code over script-controlled values: getters, `toJSON`, proxy traps) as a realm job through the
 * scope's `callInRealm` trampoline under the round clock re-armed with `budgetMs`: script code it reaches runs inside
 * a watchdog-bounded drain, never on the host stack, so a spin ends as {@link UNREAD} instead of wedging the host.
 */
function readSettledInRealm(round: OpenedExploreRound, budgetMs: number, read: () => SettledRead) {
  return new Promise<SettledRead>(resolve => {
    round.clock.arm(budgetMs, () => resolve(UNREAD))
    void round.scope.call(read, []).then(o => {
      resolve(
        o.ok
          ? (o.value as SettledRead)
          : { error: describeProveScriptError(o, '-', 'script_error') },
      )
    })
  }).finally(() => round.clock.end())
}

/** One host-recorded exchange as explore mode reads it (the host's `RecordedProveExchange` is a superset). */
export interface ExploreRecordedExchange {
  readonly exchangeId: string
  readonly actorPersona: string
  /** Host-attested actor tenant (`RecordedRoundExchange` carries it); absent => no `grant_seed` canary hit. */
  readonly actorTenant?: string | null
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly responseBody: string
  readonly requestBody: string | undefined
  readonly origin?: string
  readonly requestHeaders?: NonNullable<HeaderBag>
  readonly responseHeaders?: NonNullable<HeaderBag>
  /** Transport-level clip of the response body (broker response-size bound). */
  readonly bodyTruncated?: boolean
  /** Broker custody of a binary response's raw bytes (absent: `responseBody` is the exact wire text). */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
}

/** Host directory a round's exchanges are archived in (`<scratchDir>/exchanges`): the writer's and readers' one path. */
export const exploreExchangesHostDir = (scratchDir: string): string => join(scratchDir, 'exchanges')

/** Archive target of one exchange: `<exchangesDir>/<runTag>-e<index>.{meta.json,body}`. */
export interface ExploreExchangeArchiveTarget {
  readonly exchangesDir: string
  /** Container-visible directory the artifact paths are rendered under. */
  readonly containerDir: string
  readonly runTag: string
  readonly index: number
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

/** Container mount of the explore scratch dir (artifact paths the model reads are rendered under it). */
const EXPLORE_SCRATCH_CONTAINER_ROOT = '/kovo-scratch'
const SAFE_RUN_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/

/**
 * Exact credential values an exchange itself carried on sensitive headers (`isSensitiveHttpHeaderName`): the whole
 * value, every `cookie` / `set-cookie` pair value (URL-decoded too) and an auth-scheme token. These attested
 * runtime values are scrubbed byte-exactly from every archived field (no wordlists, no shape guessing).
 */
function exchangeCredentialSecrets(ex: ExploreRecordedExchange): NamedSecret[] {
  const values = new Set<string>()
  const pairValue = (pair: string) => {
    const eq = pair.indexOf('=')
    if (eq <= 0) return
    const value = pair.slice(eq + 1).trim()
    values.add(value)
    const decoded = urlDecodedCookieValue(value)
    if (decoded !== null) values.add(decoded)
  }
  for (const headers of [ex.requestHeaders, ex.responseHeaders]) {
    for (const [name, raw] of Object.entries(headers ?? {})) {
      if (typeof raw !== 'string' || !isSensitiveHttpHeaderName(name)) continue
      const value = raw.trim()
      values.add(value)
      const lower = name.toLowerCase()
      if (lower === 'cookie' || lower.startsWith('set-cookie'))
        cookieHeaderPairs(value, lower !== 'cookie').forEach(pairValue)
      const words = value.split(/\s+/)
      if (words.length === 2) values.add(words[1]!)
    }
  }
  return [...values].filter(v => v.length >= 4).map(value => ({ value, placeholder: '[redacted]' }))
}

/** Mint scrub (host) + exact credential scrub of one exchange, applied identically to every archived field. */
function exactScrubberOf(ex: ExploreRecordedExchange, scrub: (text: string) => string) {
  const secrets = exchangeCredentialSecrets(ex)
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  const text = (t: string) => (matcher ? matcher.redact(scrub(t)) : scrub(t))
  const headers = (h: Readonly<Record<string, string>> | undefined) =>
    redactHeaders(
      Object.fromEntries(Object.entries(h ?? {}).map(([k, v]) => [k, text(String(v))])),
      secrets,
    )
  return { text, headers }
}

function headerOf(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name) return v
  return ''
}

/** The `.body` bytes (clipped to `archiveBodyBytes`): scrubbed raw custody bytes, else the exact-scrubbed UTF-8 text. */
function archivedBodyBytes(
  custody: RuntimeResponseBinaryCustody | undefined,
  body: string,
  text: (t: string) => string,
): { readonly bytes: Buffer; readonly clippedBytes: number } {
  const cap = PROVE_SCRIPT_IO_BUDGETS.archiveBodyBytes
  if (custody === undefined) {
    const clipped = clipUtf8(body, cap)
    return { bytes: Buffer.from(clipped.text, 'utf8'), clippedBytes: clipped.clippedBytes }
  }
  const raw = scrubbedCustodyBytes(custody, text)
  return { bytes: raw.subarray(0, cap), clippedBytes: Math.max(0, raw.length - cap) }
}

function archiveExploreExchange(
  ex: ExploreRecordedExchange,
  body: string,
  x: ReturnType<typeof exactScrubberOf>,
  target: ExploreExchangeArchiveTarget,
): ExploreExchangeArchiveRef {
  if (!SAFE_RUN_TAG_RE.test(target.runTag)) throw new TypeError('invalid explore archive run tag')
  const stem = `${target.runTag}-e${target.index}`
  // A binary response archives its scrubbed raw bytes (lossless `.body`), never the U+FFFD text decode.
  const { bytes, clippedBytes } = archivedBodyBytes(ex.binaryCustody, body, x.text)
  if (clippedBytes > 0) target.onCounter?.('coding_prove.explore_archive_body_clipped')
  const contentType = headerOf(ex.responseHeaders, 'content-type')
  const ref: ExploreExchangeArchiveRef = {
    artifact: `${target.containerDir}/${stem}.body`,
    meta: `${target.containerDir}/${stem}.meta.json`,
    contentType,
    bodyBytes: bytes.length,
    bodyDigest: `sha256:${createHash('sha256').update(bytes).digest('hex')}`,
    bodyTruncated:
      clippedBytes > 0 || ex.bodyTruncated === true || ex.binaryCustody?.truncated === true,
  }
  const meta = {
    exchangeId: ex.exchangeId,
    persona: ex.actorPersona,
    status: ex.status,
    method: ex.method,
    url: redactSignedUrlQueryParams(x.text(`${ex.origin ?? ''}${ex.pathAndQuery}`)),
    requestHeaders: x.headers(ex.requestHeaders),
    requestBody: ex.requestBody === undefined ? null : x.text(ex.requestBody),
    responseHeaders: x.headers(ex.responseHeaders),
    ...ref,
  }
  mkdirShared(target.exchangesDir)
  writeFileAtomic(join(target.exchangesDir, `${stem}.body`), bytes, SHARED_FILE_MODE)
  writeFileAtomic(
    join(target.exchangesDir, `${stem}.meta.json`),
    `${JSON.stringify(meta, null, 2)}\n`,
    SHARED_FILE_MODE,
  )
  target.onCounter?.('coding_prove.explore.exchange_archived')
  return ref
}

/**
 * Bounded explore summary of one recorded exchange. The preview passes through the host's mint scrub plus the
 * exchange's exact credential scrub. With an archive `target`, the full exact-scrubbed exchange is also written to
 * disk; a failed write is counted (`coding_prove.explore.exchange_archive_failed`) and surfaced as `archiveError`.
 */
export function summarizeExploreExchange(
  ex: ExploreRecordedExchange,
  scrub: (text: string) => string,
  onClipped?: () => void,
  target?: ExploreExchangeArchiveTarget,
  redirectCanaryOrigins: ReadonlySet<string> = new Set(),
  personaCanaries: readonly OwnedPersonaCanary[] = [],
): ProveExploreExchange {
  const x = exactScrubberOf(ex, scrub)
  const body = x.text(ex.responseBody)
  const preview = clipUtf8(body, PROVE_SCRIPT_IO_BUDGETS.previewBytes)
  if (preview.clippedBytes > 0) onClipped?.()
  const canaryOrigin = redirectCanaryOriginOf(ex, redirectCanaryOrigins)
  const requestUrl = `${ex.origin ?? 'http://target.invalid'}${ex.pathAndQuery}`
  const location = redirectLocationTemplateOf(
    { status: ex.status, headers: ex.responseHeaders, requestUrl },
    part => exploreWirePathOf(part, x.text),
  )
  const foreignCanaryHits = foreignCanaryHitsOf(ex, body, personaCanaries)
  let archived: Pick<ProveExploreExchange, 'archive' | 'archiveError'> = {}
  if (target) {
    try {
      archived = { archive: archiveExploreExchange(ex, body, x, target) }
    } catch (err) {
      target.onCounter?.('coding_prove.explore.exchange_archive_failed')
      const code = (err as { code?: unknown } | null)?.code
      archived = { archiveError: typeof code === 'string' ? code : 'archive_write_failed' }
    }
  }
  return {
    exchangeId: ex.exchangeId,
    persona: ex.actorPersona,
    method: ex.method,
    path: exploreWirePathOf(ex.pathAndQuery, x.text),
    status: ex.status,
    bytes: Buffer.byteLength(ex.responseBody, 'utf8'),
    preview:
      preview.clippedBytes > 0 ? `${preview.text}… [+${preview.clippedBytes} bytes]` : preview.text,
    ...(ex.requestBody !== undefined ? { requestBody: bodyDigestOf(ex.requestBody) } : {}),
    ...(canaryOrigin ? { redirectCanaryOrigin: canaryOrigin } : {}),
    ...(location === null ? {} : { redirectLocationTemplate: location }),
    bodyDigest: `sha256:${createHash('sha256').update(body, 'utf8').digest('hex')}`,
    foreignCanaryHits,
    ...archived,
  }
}

/** An explore round the host opened (`openRoundSandbox(0, ...)`): VM realm, rejection scope and round state. */
export interface OpenedExploreRound {
  readonly vmContext: Context
  /** The round's ONE deadline, bounding the script phase, cleanups and every drain of the realm's microtasks. */
  readonly clock: ProveRoundClock
  readonly scope: VmRejectionScope
  readonly roundAbort: AbortController
  readonly deferred: Array<() => unknown>
  /** The round's `afterEach` cleanup failures (filled by its cleanup phase). */
  readonly cleanupWarnings: readonly ProofCleanupWarning[]
  readonly notes: ReadonlyMap<string, ProveScriptNote>
  readonly exchanges: readonly ExploreRecordedExchange[]
  consoleSnapshot(): readonly string[]
  /** Origins this round minted via `kovo.mint("redirectCanary")` (read after the script phase). */
  redirectCanaryOrigins(): ReadonlySet<string>
  /** The round's owner-attributed canary mints (read after the script phase, like `redirectCanaryOrigins`). */
  personaCanaries(): readonly OwnedPersonaCanary[]
  scrub(text: string): string
}

export interface ExploreRoundDeps {
  readonly timeoutMs: number
  /** Upstream cancellation ending the script phase (`null`: only the round timeout bounds it). */
  readonly cancel: AbortSignal | null
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  /** Structured reason of a typed host error (`undefined` for plain script errors). */
  readonly reasonCodeOf: (err: unknown) => string | undefined
  /** `http_error` for host transport errors, else `script_error`. */
  readonly errorClassOf: (err: unknown) => ProofScriptErrorClass
  /**
   * Explore scratch dir: every exchange of the round is archived to `<scratchDir>/exchanges/<runTag>-e<N>.*`
   * (`runTag` defaults to a fresh random tag; `containerDir` to `/kovo-scratch/exchanges`) and the round's
   * persistent `kovo.state` (`<scratchDir>/state.json`) is handed to the sandbox opener as `io.state`. `shared` is
   * the run-shared plane (browser wire index + `kovo.fetchPageBundles` bundle archive).
   */
  readonly archive?: Omit<NonNullable<ExploreScriptInput['archive']>, 'runTag'> & {
    readonly runTag?: string
  }
}

/** Host-owned explore round I/O the sandbox opener binds: `kovo.state` exists only with a scratch dir. */
export interface ExploreRoundIo {
  readonly state?: KovoExploreState
  /**
   * `kovo.browser` scratch (`<scratchDir>/browser`, cited under `/kovo-scratch/browser`): HAR JSONL + DOM snapshots,
   * with every frame's request template appended to the run-shared wire index (`/kovo-shared/wire-index.jsonl`).
   */
  readonly browserScratch?: BrowserScratchTarget & { readonly bundles: PageBundleArchive }
  /** Run-shared `kovo.fetchPageBundles` archive (`/kovo-shared/bundles/`); absent => nothing persisted. */
  readonly bundleArchive?: PageBundleArchive
  /** Every same-origin exchange a `kovo.browser` visit captured (tallied into the outcome's `browserExchanges`). */
  readonly onBrowserExchange: (persona: string, exchange: RuntimeBrowserExchange) => void
  /** `kovo.targetLogs` spill dir (`/kovo-scratch/logs`); absent => inline lines only. */
  readonly logScratch?: ProveLogScratch
  /** The opener reports the round's `kovo.targetLogs` port kind (the outcome's `targetLogs` fact). */
  readonly onTargetLogs: (kind: ProveLogsPort['kind']) => void
}

/**
 * The io of a `--prove` round: no explore `kovo.state` file (a proof reads the host's frozen snapshot), no scratch,
 * no bundle archive; captured browser exchanges are still counted by the bridge (`wire_catalog.from_browser`) but
 * feed no explore outcome.
 */
export const PROOF_ROUND_IO: ExploreRoundIo = Object.freeze({
  onBrowserExchange: () => undefined,
  onTargetLogs: () => undefined,
})

const INVALID_EXPLORE_SCRIPT = refusedExploreOutcome({
  name: 'TypeError',
  message: 'script must be a non-empty string of JS (or a 1-line expression) using kovo.*',
  errorClass: 'script_error',
  reasonCode: 'invalid_args',
})

/**
 * Run ONE explore round to completion: open the sandbox (with `io.state` when a scratch dir is supplied), compile
 * (1-line expression allowed), execute under the round timeout, always run `afterEach` cleanups and drain the
 * realm, then project console / notes / exchanges / return value.
 * Never settles: no confirmation kernel, no `FindingSink`, no custody.
 */
export async function runExploreRound(
  input: ProveExploreInput,
  open: (io: ExploreRoundIo) => OpenedExploreRound,
  deps: ExploreRoundDeps,
): Promise<ProveExploreOutcome> {
  const { timeoutMs, onCounter } = deps
  onCounter?.('coding_prove.explore.calls')
  if (typeof input?.script !== 'string' || input.script.trim().length === 0) {
    return INVALID_EXPLORE_SCRIPT
  }
  // A host-bound archive rides the input (the caller's worker scratch) unless the host pinned one in `deps`.
  const archive = deps.archive ?? input.archive
  // The state scrub and realm resolve to the opened round's (state ops only run once the round is open).
  let opened: OpenedExploreRound | undefined
  const state =
    archive &&
    openExploreState(archive.scratchDir, {
      onCounter,
      scrub: t => opened?.scrub(t) ?? t,
      realm: () => opened?.vmContext,
    })
  const bundleArchive =
    archive &&
    openPageBundleArchive({
      shared: archive.shared,
      scrub: t => exactRoundScrub(opened, t),
      onCounter,
    })
  // Browser artifacts sit beside `exchanges/` (same scratch root, same container mount); the wire index and the
  // bundle archive (every in-scope script chunk a visit loads) are run-shared.
  const browserScratch = archive &&
    bundleArchive && {
      ...browserScratchTargetOf(
        archive.scratchDir,
        posix.dirname(archive.containerDir ?? `${EXPLORE_SCRATCH_CONTAINER_ROOT}/exchanges`),
        archive.shared,
      ),
      bundles: bundleArchive,
    }
  let browserExchanges = 0
  const logs: { kind: ProveLogsPort['kind'] } = { kind: 'unavailable' }
  const round = open({
    ...(state ? { state } : {}),
    ...(browserScratch ? { browserScratch } : {}),
    ...(bundleArchive ? { bundleArchive } : {}),
    ...exploreLogScratchOf(archive, `${EXPLORE_SCRATCH_CONTAINER_ROOT}/exchanges`),
    onBrowserExchange: () => {
      browserExchanges += 1
      onCounter?.('coding_prove.explore.browser_exchanges')
    },
    onTargetLogs: kind => void (logs.kind = kind),
  })
  opened = round
  const filename = 'kovo-explore.js'
  let returned: unknown
  const failed = (err: unknown, cls: ProofScriptErrorClass, code?: string) => ({
    error: describeProveScriptError(err, filename, cls, code),
  })
  const timedOut = (err: unknown): SettledRead => {
    const { error } = failed(err, 'sandbox_timeout', 'sandbox_timeout')
    return { error: { ...error, message: roundTimeoutHintOf(error.message) } }
  }
  // Reads the script's settled outcome (its value or failure reason, both script-controlled) — never on the host stack.
  let read: () => SettledRead
  try {
    const { script } = compileProveScript(input.script, filename, true)
    await runRoundScriptWithTimeout({
      round: 1,
      timeoutMs,
      start: () =>
        Promise.resolve(script.runInContext(round.vmContext, { timeout: timeoutMs })).then(v => {
          returned = v
        }),
      scope: round.scope,
      abort: round.roundAbort,
      driven: { realm: round.vmContext, clock: round.clock },
      cancel: deps.cancel,
      onCounter,
    })
    const floating = round.scope.unhandled()
    const unhandled = 'unhandled_script_rejection'
    read = floating
      ? () =>
          failed(floating.reason, 'script_error', deps.reasonCodeOf(floating.reason) ?? unhandled)
      : () => ({ text: valueTextOf(returned) })
  } catch (err) {
    read = () =>
      isProveTimeoutError(err)
        ? timedOut(err)
        : failed(err, deps.errorClassOf(err), deps.reasonCodeOf(err))
  } finally {
    round.roundAbort.abort(new Error('explore script phase ended'))
  }
  let settled: SettledRead
  try {
    settled = await readSettledInRealm(round, timeoutMs, read)
    if (settled === UNREAD) onCounter?.('coding_prove.explore.outcome_read_timeout')
  } finally {
    await runDeferredCleanups(round.deferred, timeoutMs, onCounter, {
      realm: round.vmContext,
      clock: round.clock,
    })
    await closeAndDrainScope(round.clock.runtime, round.scope, timeoutMs, onCounter)
  }
  const clipped = (what: string) => () => onCounter?.(`coding_prove.explore_${what}_clipped`)
  const error = 'error' in settled ? settled.error : undefined
  onCounter?.(
    error
      ? `coding_prove.explore.failed.${error.reasonCode ?? error.errorClass}`
      : 'coding_prove.explore.ok',
  )
  const value =
    'text' in settled ? projectExploreText(settled.text, clipped('return_value')) : undefined
  // The caller's script id (`r<N>`) names the archive; a host-pinned archive without one gets a fresh random tag.
  const runTag = archive?.runTag
  const [canaryOrigins, personaCanaries] = [round.redirectCanaryOrigins(), round.personaCanaries()]
  const archiveTarget = archive && {
    exchangesDir: exploreExchangesHostDir(archive.scratchDir),
    containerDir: archive.containerDir ?? `${EXPLORE_SCRATCH_CONTAINER_ROOT}/exchanges`,
    runTag: runTag ?? `x${Date.now().toString(36)}${randomBytes(3).toString('hex')}`,
    onCounter,
  }
  const exchanges = round.exchanges.map((ex, i) =>
    summarizeExploreExchange(
      ex,
      t => round.scrub(t),
      clipped('preview'),
      archiveTarget && { ...archiveTarget, index: i + 1 },
      canaryOrigins,
      personaCanaries,
    ),
  )
  const grantSeedHits = grantSeedHitCountOf(exchanges)
  if (grantSeedHits > 0) onCounter?.(GRANT_SEED_FOREIGN_HIT_COUNTER, grantSeedHits)
  // The round's DevTools HAR 1.2 beside `exchanges/` (`rounds/<runTag>/network.har`), scrubbed round-wide.
  const roundHar =
    archive &&
    archiveTarget &&
    writeRoundHarArtifact(
      round.exchanges,
      input.script,
      { scrub: t => round.scrub(t), secrets: round.exchanges.flatMap(exchangeCredentialSecrets) },
      {
        ...archiveTarget,
        scratchDir: archive.scratchDir,
        containerRoot: posix.dirname(archiveTarget.containerDir),
      },
    )
  return {
    ok: error === undefined,
    exitCode: error === undefined ? 0 : 1,
    ...(value !== undefined ? { returnValue: value } : {}),
    consoleLines: round.consoleSnapshot(),
    notes: [...round.notes.values()].map(n => ({ ...n })),
    exchanges,
    browserExchanges,
    autoSettle: NO_AUTO_SETTLE, // the host replaces it with the opened round's `kovo.diff` reading
    ...(error ? { error } : {}),
    ...(roundHar ? { roundHar } : {}),
    ...(logs.kind === 'bound' ? { targetLogs: 'bound' as const } : {}),
    ...(round.cleanupWarnings.length > 0 ? { cleanupWarnings: [...round.cleanupWarnings] } : {}),
  }
}

/**
 * Exact scrub of a body the round persists to the run-shared plane: the host mint scrub plus every attested credential
 * value the round's own exchanges carried on sensitive headers (`exchangeCredentialSecrets`). Fails closed before the
 * round is open (no unscrubbed byte can be written).
 */
function exactRoundScrub(round: OpenedExploreRound | undefined, text: string): string {
  if (!round) throw new Error('explore round is not open: refusing to persist an unscrubbed body')
  const secrets = round.exchanges.flatMap(exchangeCredentialSecrets)
  const scrubbed = round.scrub(text)
  return secrets.length > 0
    ? compileSecretMatcher(secrets, { minLength: 4 }).redact(scrubbed)
    : scrubbed
}

/** The round call gate every async `kovo.*` call parks behind (`createRoundCallGate`). */
export type RoundCallGate = <T>(op: () => Promise<T>) => Promise<T>

/**
 * `kovo.browser` of one round (proof and explore alike): the rendered-visit bridge (`createProveBrowserApi`) over the
 * run's broker-proxied browser port, relative urls resolving against the target `origin`, every call behind the round
 * call `gate`. Each visit result returns its captured exchanges to the script itself (counted
 * `wire_catalog.from_browser`). Without a bound port every call rejects with the typed `browser_unavailable` misuse
 * error — never an HTTP GET passed off as a rendered visit.
 */
export function roundBrowserApi(
  binding: ProveBrowserBinding,
  gate: RoundCallGate,
  /** The round io: an explore round's `browserScratch` persists per-visit HAR JSONL + DOM snapshots. */
  io: ExploreRoundIo,
  scope: Omit<
    CreateProveBrowserApiOptions,
    'browserPort' | 'allowedOrigins' | 'onCapturedExchange' | 'scratch'
  > & {
    readonly origin: string
    readonly origins: Iterable<string>
    /** The round's quiesce admission of every page subrequest (`roundBrowserQuiesceOf`). */
    readonly quiesceOf: ProveRoundQuiesceOf
  },
): ProveBrowserApi {
  const { origin, origins, quiesceOf, ...options } = scope
  const others = [...origins].filter(o => o !== origin && isCanonicalHttpOrigin(o))
  let api: ProveBrowserApi
  switch (binding.kind) {
    case 'bound':
      api = createProveBrowserApi({
        ...options,
        browserPort: binding.forRound(quiesceOf),
        allowedOrigins: [origin, ...others],
        onCapturedExchange: io.onBrowserExchange,
        ...(io.browserScratch ? { scratch: io.browserScratch } : {}),
      })
      break
    case 'unavailable': {
      const unavailable = browserUnavailable(options.emitCounter, binding.reason)
      api = { visit: unavailable, session: unavailable }
      break
    }
    default:
      return assertNever(binding, 'ProveBrowserBinding')
  }
  return Object.freeze({
    visit: (...a: Parameters<ProveBrowserApi['visit']>) => gate(() => api.visit(...a)),
    session: (...a: Parameters<ProveBrowserApi['session']>) => gate(() => api.session(...a)),
  })
}

function browserUnavailable(emitCounter: (name: string, delta?: number) => void, reason: string) {
  return async (): Promise<never> => {
    emitCounter('coding_prove.browser.unavailable')
    throw new ProveSandboxApiMisuseError(
      `kovo.browser: this run has no rendered browser bound (${reason}); use user.fetch / kovo.fetchPageBundles instead`,
      'await kovo.browser.visit(persona, url, { attest?, timeoutMs? })',
      'browser_unavailable',
    )
  }
}

/**
 * `kovo.state` of one round: the explore io's state (none without a scratch dir); in `--prove` a fresh round-local
 * view over the host-supplied frozen explore snapshot (`ProofScriptInput.stateSnapshot`, empty when none).
 */
export function roundStateApi(
  round: 0 | 1 | 2,
  io: ExploreRoundIo,
  proof: {
    readonly snapshot: Readonly<Record<string, unknown>>
    readonly realm: () => Context | undefined
    readonly onCounter: ((name: string, delta?: number) => void) | undefined
  },
): { readonly state?: KovoExploreState } {
  if (round !== 0) return { state: createProveSnapshotState(proof.snapshot, proof) }
  return io.state ? { state: io.state } : {}
}

/** Read-only, secret-free scope metadata exposed as `kovo.origin` / `kovo.origins` / `kovo.personas`. */
export function sandboxScopeMetadataOf(
  origin: string,
  origins: Iterable<string>,
  personas: Iterable<PersonaMetadata>,
) {
  return {
    origin,
    origins: Object.freeze([...origins]),
    personas: Object.freeze([...personas].map(personaMetadataView)),
  }
}
