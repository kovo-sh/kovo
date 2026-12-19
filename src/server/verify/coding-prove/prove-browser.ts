/**
 * `kovo.browser` sandbox bridge (`layer: verify`): rendered DOM / XHR inspection for proof and explore scripts over
 * the host's broker-proxied `ScopedBrowser` runtime port. Scripts name a persona HANDLE and an in-scope URL; this
 * module validates both fail-closed BEFORE any browser lease opens, never sees or returns credential material
 * (the port projection is header-free and secret-scrubbed), and returns a frozen, plain-data copy. C-8 attestation:
 * a script that plants a payload BEFORE the visit mints its own `attestationNonce`, embeds
 * `__kovoAttestExecution(nonce)` in that payload and passes the same nonce here; `c8Attested` is true only when the
 * rendered page presented it through the host binding from the approved origin. Round mint handles in the url,
 * `attestationNonce` and fill values resolve to host plaintext (`ProveBrowserCustody`), so a host-minted
 * `kovo.mint('browserExecNonce')` handle arms the visit; every armed navigation (with its `role` slot and the host
 * attestor's own counters) is recorded on the round for the `browser_exec` settlement. Unknown option keys fail closed.
 *
 *   await kovo.browser.visit(persona, url, { attest?, attestationNonce?, role?, timeoutMs? })
 *   await kovo.browser.session(persona, url, [step, ...], { attest?, attestationNonce?, role?, timeoutMs? })
 *
 * Every same-origin XHR/fetch the page issued is reported to `onCapturedExchange` (wire-catalog seeding) and counted
 * in `wire_catalog.from_browser`; every visit counts `coding_prove.browser.visits`. With a bound scratch dir every
 * captured wire frame (4xx/5xx and request bodies included) lands, redacted, in `har.path` (one JSONL record per
 * frame, `browser.har_scratch.frames_written`) and each `domSnapshot` step returns its rendered-DOM file `path`.
 * Every frame's scrubbed request template (codec-decoded `operationKey`, headers with credential values redacted, body
 * template) is appended to the run-shared `har.wireIndex` (`/kovo-shared/wire-index.jsonl`,
 * `browser.wiretap_ops_indexed`) and rides its exchange, so multiplexed RPC calls never collapse into `POST /page`.
 */
import ts from 'typescript-v6'
import type {
  RuntimeBrowserAttestation,
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserExchange,
  RuntimeBrowserScratch,
  RuntimeBrowserInputFile,
  RuntimeBrowserStep,
  RuntimeBrowserSubresources,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isCanonicalHttpOrigin } from '../../boundary/browser/port.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import {
  MIN_CALLER_ATTESTATION_NONCE_CHARS,
  type ScopedBrowserRuntime,
  type ScopedBrowserVisitOptions,
} from '../../boundary/browser/scoped-browser-grant.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import { maxBrowserTimeoutMs } from '../../boundary/browser/scoped-browser-visit-validation.ts'
import { UNGUARDED_REQUESTS } from '../../boundary/browser/wire-tap-request-guard.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import { BrokerDenied } from '../../boundary/transport/broker-types.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import { htmlTokens } from '../../core/http/html-wire-codec.ts'

const VISIT_OPTS =
  "{ attest?: boolean, attestationNonce?: string, role?: 'probe' | 'control', timeoutMs?: number }"
const VISIT_USAGE =
  `await kovo.browser.visit(persona, url, ${VISIT_OPTS}) — attestationNonce (a kovo.mint('browserExecNonce') ` +
  `handle, or >= ${MIN_CALLER_ATTESTATION_NONCE_CHARS} unpredictable chars; implies attest) is the value your ` +
  `planted payload passes to ${KOVO_EXECUTION_ATTESTATION_BINDING}(nonce); c8Attested reports whether it executed; ` +
  "role ('probe' | 'control', needs attestationNonce) is the browser_exec settlement slot of the navigation"
const SESSION_USAGE =
  "await kovo.browser.session(persona, url, [{ kind: 'fill' | 'selectOption', selector, value } | " +
  "{ kind: 'click' | 'hover', selector } | { kind: 'waitForSelector', selector, timeoutMs? } | " +
  "{ kind: 'waitForXhr', urlPattern?, timeoutMs? } | { kind: 'navigate', url } | { kind: 'formPost', url, fields } | " +
  "{ kind: 'setInputFiles', selector, files: [{ name, mimeType, content, encoding: 'utf8' | 'base64' }] } | " +
  "{ kind: 'domSnapshot' } (explore only)], " +
  `${VISIT_OPTS}?)`

export type ProveBrowserPort = ScopedBrowserRuntime

/** Settlement slots of an armed navigation (the `browser_exec` probe and its clean twin). */
export const PROVE_BROWSER_ROLES = ['probe', 'control'] as const
export type ProveBrowserRole = (typeof PROVE_BROWSER_ROLES)[number]
const VISIT_OPTION_KEYS: ReadonlySet<string> = new Set([
  'attest',
  'attestationNonce',
  'role',
  'timeoutMs',
])

export interface ProveBrowserVisitOptions {
  readonly attest?: boolean
  /** C-8 nonce (a `browserExecNonce` mint handle or script-made) the planted payload presents (implies `attest`). */
  readonly attestationNonce?: string
  /** `browser_exec` settlement slot of this armed navigation (requires `attestationNonce`). */
  readonly role?: ProveBrowserRole
  readonly timeoutMs?: number
}

/**
 * One armed navigation as `kovo.browser` hands it to round custody: the attestation record plus the visit's passive
 * subresource gate facts (`null` when the port reported none), which the `browser_exec` settlement's
 * `xss_no_sink_witness` diagnostics name.
 */
export type ProveBrowserNavigation = Omit<BrowserAttestationRecord, 'navigationId'> & {
  readonly subresources: RuntimeBrowserSubresources | null
}

/**
 * Round custody of `kovo.browser` navigations: mint handles resolve to host plaintext before any lease opens, and
 * every attestation-armed navigation is recorded on the round (`recordBrowserAttestation`) and projected as a
 * `HostBrowserTrace` into the host's evidence binding (`roundBrowserCustody`, `projectBrowserTrace`).
 */
export interface ProveBrowserCustody {
  /** Swap round mint handles in an already origin-checked absolute url (path, query and fragment). */
  readonly resolveUrl: (href: string) => string
  /** Swap round mint handles in a plain value (`attestationNonce`, fill / selectOption values). */
  readonly resolveText: (text: string) => string
  /** Recorded round exchanges so far: only these completed before a navigation that starts now. */
  readonly exchangeCount: () => number
  /** Milliseconds left on the round's one deadline (`ProveRoundClock`); `null` before the round clock arms. */
  readonly remainingRoundMs: () => number | null
  readonly recordNavigation: (nav: ProveBrowserNavigation) => void
}

export interface ProveBrowserApi {
  visit(
    persona: string,
    url: string,
    opts?: ProveBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
  session(
    persona: string,
    url: string,
    steps: readonly RuntimeBrowserStep[],
    opts?: ProveBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
}

export interface CreateProveBrowserApiOptions {
  readonly browserPort: ProveBrowserPort
  readonly emitCounter: (name: string, delta?: number) => void
  readonly onCapturedExchange: (persona: string, exchange: RuntimeBrowserExchange) => void
  /** Canonical approved origins; a relative `url` resolves against the first. */
  readonly allowedOrigins: readonly string[]
  /** Configured persona handles the round may drive (unauthenticated aliases resolve to `anonymous`). */
  readonly personas: readonly string[]
  readonly custody: ProveBrowserCustody
  /** Round cancellation: aborting tears down any open browser lease. */
  readonly signal?: AbortSignal
  /** Explore scratch (`/kovo-scratch/browser`): per-visit HAR JSONL + DOM snapshots. Absent => no `har`. */
  readonly scratch?: Omit<RuntimeBrowserScratch, 'onCounter'>
}

function misuse(problem: string, usage: string, reasonCode = 'sandbox_api_misuse'): never {
  throw new ProveSandboxApiMisuseError(problem, usage, reasonCode)
}

/**
 * The realm membrane for one `kovo.browser` call: every script-supplied argument (persona, url, steps, options) as a
 * script-free host copy (`snapshotRealmInput`), taken ONCE before any host read. Validation runs on the host queue
 * outside the round watchdog, so a getter, Proxy trap or own `toString` on a step or option never runs there, and a
 * value read twice (checked, then resolved) can never change between reads; a Proxy, accessor, function or opaque
 * intrinsic fails closed as `sandbox_api_misuse`.
 */
function browserArgs(scriptArgs: readonly unknown[], usage: string): unknown[] {
  const fail = (problem: string): Error => new ProveSandboxApiMisuseError(problem, usage)
  return snapshotRealmInput([...scriptArgs], 'args', NO_REALM_HANDLES, fail) as unknown[]
}

/**
 * A broker refusal of the drive itself (`BrokerDenied`: tier, visit path, scope, selector or destructive-input policy)
 * re-raised as a script-facing misuse carrying the structured denial reason (the admission `reasonCode`, else
 * `broker_denied` for broker-local refusals) and the refused navigation origin; any other error passes through as-is.
 */
function brokerDeniedMisuse(err: unknown, href: string, usage: string): unknown {
  if (!(err instanceof BrokerDenied)) return err
  const reason = err.reasonCode ?? 'broker_denied'
  return new ProveSandboxApiMisuseError(
    `broker.denied reason=${reason} origin=${new URL(href).origin}: ${err.message}`,
    usage,
  )
}

/**
 * The visit's wire deadline bounded by the round's remaining deadline. A script `timeoutMs` (or, when absent, the
 * port's `maxBrowserTimeoutMs` default) past it would keep the browser lease driving after the round expired and lose
 * the whole round, so the visit gets the remaining round budget instead (`coding_prove.browser.timeout_clamped`).
 */
function roundBoundedTimeout(
  requested: number | undefined,
  remainingMs: number | null,
  emitCounter: (name: string, delta?: number) => void,
): { timeoutMs?: number } {
  const asRequested = requested === undefined ? {} : { timeoutMs: requested }
  if (remainingMs === null) return asRequested
  if (Math.min(requested ?? maxBrowserTimeoutMs, maxBrowserTimeoutMs) <= remainingMs)
    return asRequested
  emitCounter('coding_prove.browser.timeout_clamped')
  return { timeoutMs: remainingMs }
}

/** A `kind: 'domSnapshot'` property (identifier or string key, string-literal value) of an object literal. */
const isDomSnapshotKind = (p: ts.ObjectLiteralElementLike): boolean =>
  ts.isPropertyAssignment(p) &&
  (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
  p.name.text === 'kind' &&
  ts.isStringLiteralLike(p.initializer) &&
  p.initializer.text === 'domSnapshot'

/** A literal `{ kind: 'domSnapshot', ... }` element of an array literal (a `kovo.browser.session` step list). */
export const isDomSnapshotStepLiteral = (node: ts.Node): boolean =>
  ts.isObjectLiteralExpression(node) &&
  ts.isArrayLiteralExpression(node.parent) &&
  node.properties.some(isDomSnapshotKind)

/**
 * `--prove` preflight refusal of literal browser `domSnapshot` steps: proof rounds bind no scratch dir, so such a
 * step can never run (`validateSteps` refuses it with `browser_scratch_unavailable` after Round 1 already opened).
 * `lines` = 1-based script lines of every `isDomSnapshotStepLiteral` node the single-pass preflight scan
 * (`prove-script-preflight.ts`) found; `null` when there is none. Explore scripts keep the step.
 */
export function domSnapshotStepDiagnostic(lines: readonly number[]): ProveDiagnostic | null {
  if (lines.length === 0) return null
  return {
    code: 'browser_scratch_unavailable',
    observed:
      `preflight: kovo.browser.session step { kind: 'domSnapshot' } at line(s) ${lines.join(', ')}; ` +
      '--prove rounds bind no scratch dir, so the step can never run; no request sent',
    expected:
      '--prove session steps: fill | selectOption | click | hover | waitForSelector | waitForXhr | navigate',
    fix: [
      'drop the domSnapshot step: every kovo.browser visit / session result already returns the rendered DOM as ' +
        'domHtml (domHtmlTruncated when a size ceiling clipped it)',
      'need the rendered DOM on disk? snapshot it from an explore script (its scratch dir is /kovo-scratch), then prove',
    ],
    errorLine: lines[0]!,
  }
}

function optionalTimeout(s: Record<string, unknown>, i: number): { timeoutMs?: number } {
  const t = s.timeoutMs
  if (t !== undefined && (typeof t !== 'number' || !(t > 0)))
    misuse(`steps[${i}].timeoutMs must be > 0`, SESSION_USAGE)
  return t !== undefined ? { timeoutMs: t } : {}
}

function requiredString(s: Record<string, unknown>, key: string, i: number, kind: string): string {
  const v = s[key]
  if (typeof v !== 'string' || v.length === 0)
    misuse(`steps[${i}].${key} must be a non-empty string for ${kind}`, SESSION_USAGE)
  return v
}

/** `formPost` fields: a plain object of string values (handles resolved like `fill` values), fail closed otherwise. */
function formFields(
  raw: unknown,
  i: number,
  resolveText: (text: string) => string,
): Record<string, string> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
    misuse(`steps[${i}].fields must be an object of string values for formPost`, SESSION_USAGE)
  const fields: Record<string, string> = {}
  for (const [name, value] of Object.entries(raw)) {
    if (typeof value !== 'string')
      misuse(`steps[${i}].fields.${name} must be a string for formPost`, SESSION_USAGE)
    fields[name] = resolveText(value)
  }
  return fields
}

/**
 * `setInputFiles` files at `at`: in-memory `{ name, mimeType, content, encoding }` records (utf8 name / content resolve
 * handles like `fill` values). Shape only: the browser boundary screens basename, media type, base64 and byte budget.
 * Shared by `kovo.browser.session` steps and the live page's `locator.setInputFiles` (`prove-playwright-page.ts`).
 */
export function browserInputFilesOf(
  raw: unknown,
  at: string,
  usage: string,
  resolveText: (text: string) => string,
): RuntimeBrowserInputFile[] {
  if (!Array.isArray(raw) || raw.length === 0)
    misuse(`${at} must be a non-empty array for setInputFiles`, usage)
  return raw.map((f: unknown, j): RuntimeBrowserInputFile => {
    const file = (f ?? {}) as Record<string, unknown>
    const { name, mimeType, content, encoding } = file
    if (typeof name !== 'string' || typeof mimeType !== 'string' || typeof content !== 'string')
      misuse(`${at}[${j}] needs string name, mimeType and content for setInputFiles`, usage)
    if (encoding !== 'utf8' && encoding !== 'base64')
      misuse(`${at}[${j}].encoding must be 'utf8' or 'base64' for setInputFiles`, usage)
    const text = encoding === 'utf8' ? resolveText(content) : content
    return { name: resolveText(name), mimeType, content: text, encoding }
  })
}

/** Name or decoded content of any uploaded file carries the nonce (the session itself delivered the payload). */
const inputFilesCarry = (files: readonly RuntimeBrowserInputFile[], nonce: string): boolean =>
  files.some(f => {
    const text =
      f.encoding === 'utf8' ? f.content : Buffer.from(f.content, 'base64').toString('utf8')
    return f.name.includes(nonce) || text.includes(nonce)
  })

/**
 * Validate session steps fail-closed. `navigate` urls pass the same origin gate as the visit url (`resolveUrl`);
 * `domSnapshot` needs a bound scratch dir to land in.
 */
function validateSteps(
  raw: unknown,
  resolveUrl: (url: unknown) => string,
  resolveText: (text: string) => string,
  hasScratch: boolean,
): RuntimeBrowserStep[] {
  if (!Array.isArray(raw) || raw.length === 0)
    misuse('steps must be a non-empty array', SESSION_USAGE)
  return raw.map((step: unknown, i): RuntimeBrowserStep => {
    const s = (step ?? {}) as Record<string, unknown>
    switch (s.kind) {
      case 'click':
        return { kind: 'click', selector: requiredString(s, 'selector', i, 'click') }
      case 'hover':
        return { kind: 'hover', selector: requiredString(s, 'selector', i, 'hover') }
      case 'fill':
      case 'selectOption': {
        const selector = requiredString(s, 'selector', i, s.kind)
        if (typeof s.value !== 'string')
          misuse(`steps[${i}].value must be a string for ${s.kind}`, SESSION_USAGE)
        return { kind: s.kind, selector, value: resolveText(s.value) }
      }
      case 'waitForSelector':
        return {
          kind: 'waitForSelector',
          selector: requiredString(s, 'selector', i, 'waitForSelector'),
          ...optionalTimeout(s, i),
        }
      case 'waitForXhr': {
        const p = s.urlPattern
        if (p !== undefined && (typeof p !== 'string' || p.length === 0))
          misuse(`steps[${i}].urlPattern must be a non-empty string`, SESSION_USAGE)
        return {
          kind: 'waitForXhr',
          ...(p !== undefined ? { urlPattern: p } : {}),
          ...optionalTimeout(s, i),
        }
      }
      case 'navigate':
        return { kind: 'navigate', url: resolveUrl(s.url) }
      case 'formPost':
        return {
          kind: 'formPost',
          url: resolveUrl(s.url),
          fields: formFields(s.fields, i, resolveText),
        }
      case 'setInputFiles':
        return {
          kind: 'setInputFiles',
          selector: requiredString(s, 'selector', i, 'setInputFiles'),
          files: browserInputFilesOf(s.files, `steps[${i}].files`, SESSION_USAGE, resolveText),
        }
      case 'domSnapshot':
        if (!hasScratch)
          misuse(
            'domSnapshot needs an explore scratch dir; this round has none',
            SESSION_USAGE,
            'browser_scratch_unavailable',
          )
        return { kind: 'domSnapshot' }
      default:
        return misuse(
          `steps[${i}].kind must be fill, selectOption, click, hover, waitForSelector, waitForXhr, navigate, ` +
            'formPost, setInputFiles or domSnapshot',
          SESSION_USAGE,
        )
    }
  })
}

interface ValidVisitOptions {
  readonly port: { attest?: true; attestationNonce?: string; timeoutMs?: number }
  readonly role: ProveBrowserRole | null
}

/**
 * Validated C-8 / role / timeout options shared by `visit` and `session` (fail closed before any lease opens): only
 * known keys; `attestationNonce` (handles resolved, >= the host floor, untrimmed) implies `attest`; `role` needs an
 * `attestationNonce` (an unarmed navigation can never fill a settlement slot); `timeoutMs` must be > 0.
 */
function visitOptionsOf(
  opts: unknown,
  usage: string,
  resolveText: (text: string) => string,
): ValidVisitOptions {
  if (opts === undefined) return { port: {}, role: null }
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts))
    misuse('options must be a plain object', usage)
  const o = opts as Record<string, unknown>
  const unknownKeys = Object.keys(o).filter(k => !VISIT_OPTION_KEYS.has(k))
  if (unknownKeys.length > 0) misuse(`unknown option(s): ${unknownKeys.join(', ')}`, usage)
  const t = o.timeoutMs
  if (t !== undefined && (typeof t !== 'number' || !(t > 0))) misuse('timeoutMs must be > 0', usage)
  if (o.attest !== undefined && typeof o.attest !== 'boolean')
    misuse('attest must be a boolean', usage)
  const nonce =
    typeof o.attestationNonce === 'string' ? resolveText(o.attestationNonce) : o.attestationNonce
  if (
    nonce !== undefined &&
    (typeof nonce !== 'string' ||
      nonce.trim() !== nonce ||
      nonce.length < MIN_CALLER_ATTESTATION_NONCE_CHARS)
  )
    misuse(
      `attestationNonce must be a string of >= ${MIN_CALLER_ATTESTATION_NONCE_CHARS} chars`,
      usage,
    )
  const role = o.role
  if (role !== undefined && !PROVE_BROWSER_ROLES.includes(role as ProveBrowserRole))
    misuse(`role must be one of ${PROVE_BROWSER_ROLES.join(' | ')}`, usage)
  if (role !== undefined && nonce === undefined)
    misuse('role needs attestationNonce (only an armed navigation fills a settlement slot)', usage)
  return {
    port: {
      ...(o.attest === true || nonce !== undefined ? { attest: true as const } : {}),
      ...(typeof nonce === 'string' ? { attestationNonce: nonce } : {}),
      ...(typeof t === 'number' ? { timeoutMs: t } : {}),
    },
    role: (role as ProveBrowserRole | undefined) ?? null,
  }
}

/** Deep-frozen plain copy of one exchange (its request template's header map and body template included). */
function plainExchange(x: RuntimeBrowserExchange): RuntimeBrowserExchange {
  return Object.freeze({
    ...x,
    ...(x.requestHeaders ? { requestHeaders: Object.freeze({ ...x.requestHeaders }) } : {}),
    ...(x.requestBody ? { requestBody: Object.freeze({ ...x.requestBody }) } : {}),
  })
}

function plainAttestation(a: RuntimeBrowserAttestation): RuntimeBrowserAttestation {
  return Object.freeze({
    ...a,
    callbacks: Object.freeze(a.callbacks.map(c => Object.freeze({ ...c }))),
    shortAlias: Object.freeze({ ...a.shortAlias }),
    priorNonceCalls: Object.freeze({ ...a.priorNonceCalls }),
  })
}

function plainDocumentLoad(d: RuntimeBrowserDocumentLoad): RuntimeBrowserDocumentLoad {
  return Object.freeze({
    url: d.url,
    finalUrl: d.finalUrl,
    status: d.status,
    hops: Object.freeze(d.hops.map(h => Object.freeze({ url: h.url, status: h.status }))),
  })
}

function plainSubresources(s: RuntimeBrowserSubresources): RuntimeBrowserSubresources {
  return Object.freeze({
    documentBytes: s.documentBytes,
    denied: Object.freeze(s.denied.map(d => Object.freeze({ origin: d.origin, count: d.count }))),
    pinned: Object.freeze(s.pinned.map(p => Object.freeze({ href: p.href, sha256: p.sha256 }))),
    ...(s.deniedInitiators
      ? {
          deniedInitiators: Object.freeze(
            s.deniedInitiators.map(d =>
              Object.freeze({
                origin: d.origin,
                parser: d.parser,
                script: d.script,
                other: d.other,
              }),
            ),
          ),
        }
      : {}),
  })
}

/**
 * Elements whose text the HTML fragment serializer emits unescaped (HTML Standard 13.3 "serializing HTML fragments"),
 * so a nonce in their text body is still live markup. `title` / `textarea` (RCDATA) text is escaped and never live.
 * `plaintext` is absent: the shared tokenizer stops at it, so a nonce after it reads as not live (fail closed).
 */
// @syntactic-regex: whatwg — serializer raw-text element names (HTML Standard 13.3).
const SERIALIZER_RAW_TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'noscript',
])

/**
 * Host fact over the serialized rendered DOM, read through the shared WHATWG tokenizer: the armed nonce sits in LIVE
 * markup (a tag name, attribute name or attribute value, or a raw-text element's body) rather than an escaped text
 * node, a comment, or inert `<template>` content. A quoted `<` inside an attribute value is never a tag opening.
 */
function nonceInLiveMarkup(domHtml: string, nonce: string): boolean {
  if (!domHtml.includes(nonce)) return false
  const lowerNonce = nonce.toLowerCase()
  for (const token of htmlTokens(domHtml)) {
    if (token.inTemplate) continue
    if (token.name.includes(lowerNonce)) return true
    for (const a of token.attributes)
      if (a.name.includes(lowerNonce) || a.value.includes(nonce)) return true
    if (
      token.kind === 'rawText' &&
      SERIALIZER_RAW_TEXT_ELEMENTS.has(token.name) &&
      token.text.includes(nonce)
    )
      return true
  }
  return false
}

type VisitField = keyof RuntimeBrowserVisitResult

/**
 * One deep-freezing copier per `RuntimeBrowserVisitResult` field (`-?`: optional fields included), so a field added
 * to the port without a copier here fails typecheck instead of being silently dropped before the script sees it.
 */
const VISIT_FIELD_COPIERS: {
  readonly [K in VisitField]-?: (v: RuntimeBrowserVisitResult[K]) => RuntimeBrowserVisitResult[K]
} = {
  status: v => v,
  finalUrl: v => v,
  title: v => v,
  domText: v => v,
  domHtml: v => v,
  domHtmlTruncated: v => v === true,
  exchangesOmitted: v => v,
  exchanges: v => Object.freeze(v.map(plainExchange)),
  console: v => Object.freeze(v.map(m => Object.freeze({ type: m.type, text: m.text }))),
  steps: v => Object.freeze(v.map(s => Object.freeze({ ...s }))),
  c8Attested: v => v === true,
  c8Attestation: v => (v === null ? null : plainAttestation(v)),
  documentLoad: v => (v ? plainDocumentLoad(v) : undefined),
  subresources: v => (v ? plainSubresources(v) : undefined),
  har: v =>
    v ? Object.freeze({ path: v.path, frames: v.frames, wireIndex: v.wireIndex }) : undefined,
}

/** Deep-frozen copy of every port field (absent optional fields stay absent). */
function plainCopy(r: RuntimeBrowserVisitResult): RuntimeBrowserVisitResult {
  const out: Partial<Record<VisitField, unknown>> = {}
  for (const key of Object.keys(VISIT_FIELD_COPIERS) as VisitField[]) {
    const copy = VISIT_FIELD_COPIERS[key] as (v: unknown) => unknown
    const value = copy(r[key])
    if (value !== undefined) out[key] = value
  }
  return Object.freeze(out) as RuntimeBrowserVisitResult
}

/** Host C-8 facts of one armed visit result (shared by `kovo.browser` navigations and the render sweep). */
export type ArmedVisitFacts = Pick<
  BrowserAttestationRecord,
  | 'renderedMarkupCarriesNonce'
  | 'callback'
  | 'callbackCount'
  | 'callbacks'
  | 'documentLoad'
  | 'rejectedAttempts'
  | 'shortAlias'
  | 'priorNonceCalls'
>

/**
 * The attestor facts of a visit armed with `nonce` (plaintext, handles resolved). A port that returned no attestor
 * snapshot attested nothing (zero counters, no tuples). Witness provenance is the first verified callback whose
 * executing-context `runtimeOrigin` the host read from the invoking frame (Seam Edge E7), never the page URL nor a
 * frame-URL-derived origin; none = null.
 */
export function armedVisitFactsOf(
  result: Pick<
    RuntimeBrowserVisitResult,
    'c8Attested' | 'c8Attestation' | 'domHtml' | 'documentLoad'
  >,
  nonce: string,
  emitCounter: (name: string) => void,
): ArmedVisitFacts {
  const a = result.c8Attestation
  const verified = result.c8Attested && a !== null && a.verified
  const executing = verified ? a.callbacks.find(c => c.runtimeOrigin !== null) : undefined
  const runtimeOrigin = executing?.runtimeOrigin ?? null
  const callback =
    executing !== undefined && runtimeOrigin !== null
      ? {
          frameOrigin: runtimeOrigin,
          attestedAtMs: executing.attestedAtMs,
          frameUrl: executing.frameUrl,
        }
      : null
  if (verified && callback === null)
    emitCounter('coding_prove.browser.callback_runtime_origin_unattested')
  // Every verified callback was bound to its frame by callback-time `executionContextId -> frameId` custody.
  if (verified && a.callbacks.length > 0)
    emitCounter('coding_prove.browser.frame_ancestry_attested')
  return {
    // The armed nonce is plaintext here (handles resolved): the payload it rides reached live rendered markup.
    renderedMarkupCarriesNonce: nonceInLiveMarkup(result.domHtml, nonce),
    callback,
    callbackCount: a?.callbackCount ?? 0,
    // Every verified tuple (not just the first): the kernel judges each executing context's runtime origin.
    callbacks: Object.freeze((a?.callbacks ?? []).map(c => Object.freeze({ ...c }))),
    documentLoad: result.documentLoad ? plainDocumentLoad(result.documentLoad) : null,
    rejectedAttempts: a?.rejectedAttempts ?? 0,
    shortAlias: a?.shortAlias ?? { status: 'unattached' },
    priorNonceCalls: a?.priorNonceCalls ?? { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

/** The approved navigation scope of one round's browser: relative urls resolve against `base`. */
export interface BrowserUrlScope {
  readonly base: string
  readonly allowed: ReadonlySet<string>
  readonly emitCounter: (name: string, delta?: number) => void
}

/**
 * A script navigation url as an absolute in-scope href (round mint handles NOT yet substituted): a forged handle, an
 * invalid url, embedded credentials or an origin outside the approved scope fail closed BEFORE any page navigates
 * (`browser_origin_denied`). The one origin gate of `kovo.browser` and the live page's `goto` / `route.continue`.
 */
export function scopedBrowserHref(url: unknown, scope: BrowserUrlScope, usage: string): string {
  if (typeof url !== 'string' || url.length === 0) misuse('url must be a non-empty string', usage)
  assertNoForgedMintHandle(url, 'url')
  let abs: URL
  try {
    abs = new URL(url, scope.base)
  } catch {
    return misuse('url is not a valid URL', usage)
  }
  if (abs.username || abs.password || !scope.allowed.has(abs.origin)) {
    scope.emitCounter('coding_prove.browser.origin_denied')
    misuse('url origin is outside the approved scope', usage, 'browser_origin_denied')
  }
  return abs.href
}

export function createProveBrowserApi(options: CreateProveBrowserApiOptions): ProveBrowserApi {
  const { browserPort, emitCounter, onCapturedExchange, signal, custody } = options
  if (options.allowedOrigins.length === 0 || !options.allowedOrigins.every(isCanonicalHttpOrigin)) {
    throw new TypeError(
      'createProveBrowserApi: allowedOrigins must be non-empty canonical http(s) origins',
    )
  }
  const allowed = new Set(options.allowedOrigins)
  const personas = new Set(options.personas)
  const base = options.allowedOrigins[0] as string

  const scratch = options.scratch
    ? Object.freeze({
        dir: options.scratch.dir,
        containerDir: options.scratch.containerDir,
        shared: options.scratch.shared,
        bundles: options.scratch.bundles,
        onCounter: emitCounter,
      })
    : undefined

  const resolveUrl = (url: unknown, usage: string): string =>
    scopedBrowserHref(url, { base, allowed, emitCounter }, usage)

  /**
   * `kovo.http` parity (`dispatchPersonaOf`): a configured round persona passes as-is, an explicit unauthenticated
   * alias canonicalises to {@link ANONYMOUS_PERSONA} (the grant binding drives it with NO persona, so zero credentials
   * attach and the broker never resolves it), and any other handle fails closed before a lease opens.
   */
  const drivablePersona = (persona: unknown, usage: string): string => {
    if (typeof persona === 'string') {
      if (personas.has(persona)) return persona
      if (canonicalPersonaId(persona) === ANONYMOUS_PERSONA) return ANONYMOUS_PERSONA
    }
    const valid = [...new Set([...personas, ANONYMOUS_PERSONA])].sort().join(', ')
    return misuse(
      `persona must be a round persona handle (valid: ${valid})`,
      usage,
      'browser_persona_denied',
    )
  }

  /** Swaps round handles in a script-typed value after refusing any forged `__KOVO_MINT_` placeholder in it. */
  const resolveText = (text: string): string => {
    assertNoForgedMintHandle(text, 'a browser value')
    return custody.resolveText(text)
  }

  const resolve = (
    persona: unknown,
    url: unknown,
    usage: string,
  ): { persona: string; href: string } => {
    return {
      persona: drivablePersona(persona, usage),
      href: custody.resolveUrl(resolveUrl(url, usage)),
    }
  }

  /**
   * Drive one navigation; an armed one is recorded on the round with the host attestor's own counters and EVERY URL
   * it navigated to (the start URL, each `navigate` step, then the host-observed final URL a redirect or client-side
   * navigation landed on), never only the start URL, plus its entry (`visit` / `session`), the attesting callback's
   * host-read frame URL and whether the rendered markup carried the armed nonce.
   */
  const navigate = async (
    target: { persona: string; href: string },
    entry: BrowserAttestationRecord['entry'],
    steps: readonly RuntimeBrowserStep[],
    valid: ValidVisitOptions,
    drive: (opts: ScopedBrowserVisitOptions) => Promise<RuntimeBrowserVisitResult>,
  ): Promise<RuntimeBrowserVisitResult> => {
    const priorExchangeCount = custody.exchangeCount()
    const startedAtMs = Date.now()
    const result = await drive({
      ...valid.port,
      ...roundBoundedTimeout(valid.port.timeoutMs, custody.remainingRoundMs(), emitCounter),
      ...(signal ? { signal } : {}),
      ...(scratch ? { scratch } : {}),
      // A script `kovo.browser` visit has no caller fence (only the render sweep guards its requests).
      requestGuard: UNGUARDED_REQUESTS,
    }).catch((err: unknown) => {
      if (err instanceof BrokerDenied) emitCounter('coding_prove.browser.broker_denied')
      throw brokerDeniedMisuse(err, target.href, entry === 'visit' ? VISIT_USAGE : SESSION_USAGE)
    })
    const nonce = valid.port.attestationNonce
    if (nonce !== undefined) {
      const stepUrls = steps.flatMap(s =>
        s.kind === 'navigate' || s.kind === 'formPost' ? [s.url] : [],
      )
      custody.recordNavigation({
        navigatedUrls: [target.href, ...stepUrls, result.finalUrl],
        entry,
        ...armedVisitFactsOf(result, nonce, emitCounter),
        // Typed-in payloads (handles resolved) deliver the nonce as much as a navigated URL does.
        stepsCarryNonce: steps.some(s =>
          s.kind === 'fill' || s.kind === 'selectOption'
            ? s.value.includes(nonce)
            : s.kind === 'formPost'
              ? Object.values(s.fields).some(v => v.includes(nonce))
              : s.kind === 'setInputFiles' && inputFilesCarry(s.files, nonce),
        ),
        persona: target.persona,
        roleTag: valid.role,
        attestationNonce: nonce,
        startedAtMs,
        endedAtMs: Date.now(),
        priorExchangeCount,
        subresources: result.subresources ?? null,
      })
      emitCounter('coding_prove.browser.attestation_recorded')
    }
    return record(target.persona, result)
  }

  const record = (
    persona: string,
    result: RuntimeBrowserVisitResult,
  ): RuntimeBrowserVisitResult => {
    emitCounter('coding_prove.browser.visits')
    if (result.c8Attested) emitCounter('coding_prove.browser.c8_attested')
    for (const exchange of result.exchanges) {
      onCapturedExchange(persona, exchange)
      emitCounter('wire_catalog.from_browser')
    }
    return plainCopy(result)
  }

  return Object.freeze({
    async visit(scriptPersona: string, scriptUrl: string, scriptOpts?: ProveBrowserVisitOptions) {
      const [persona, url, opts] = browserArgs([scriptPersona, scriptUrl, scriptOpts], VISIT_USAGE)
      const target = resolve(persona, url, VISIT_USAGE)
      const valid = visitOptionsOf(opts, VISIT_USAGE, resolveText)
      return navigate(target, 'visit', [], valid, o =>
        browserPort.visitPage(target.persona, target.href, o),
      )
    },
    async session(
      scriptPersona: string,
      scriptUrl: string,
      scriptSteps: readonly RuntimeBrowserStep[],
      scriptOpts?: ProveBrowserVisitOptions,
    ) {
      const [persona, url, steps, opts] = browserArgs(
        [scriptPersona, scriptUrl, scriptSteps, scriptOpts],
        SESSION_USAGE,
      )
      const target = resolve(persona, url, SESSION_USAGE)
      const valid = validateSteps(
        steps,
        u => custody.resolveUrl(resolveUrl(u, SESSION_USAGE)),
        resolveText,
        scratch !== undefined,
      )
      const armed = visitOptionsOf(opts, SESSION_USAGE, resolveText)
      return navigate(target, 'session', valid, armed, o =>
        browserPort.runSession(target.persona, target.href, valid, o),
      )
    },
  })
}
