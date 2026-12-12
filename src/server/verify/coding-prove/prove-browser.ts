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
import type {
  RuntimeBrowserAttestation,
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserExchange,
  RuntimeBrowserScratch,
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
import type { BrowserAttestationRecord } from './prove-round-state.ts'
import { BrokerDenied } from '../../boundary/transport/broker-types.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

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
  "{ kind: 'waitForXhr', urlPattern?, timeoutMs? } | { kind: 'navigate', url } | { kind: 'domSnapshot' }], " +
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
 * every attestation-armed navigation is recorded on the round (`recordBrowserAttestation`).
 */
export interface ProveBrowserCustody {
  /** Swap round mint handles in an already origin-checked absolute url (path, query and fragment). */
  readonly resolveUrl: (href: string) => string
  /** Swap round mint handles in a plain value (`attestationNonce`, fill / selectOption values). */
  readonly resolveText: (text: string) => string
  /** Recorded round exchanges so far: only these completed before a navigation that starts now. */
  readonly exchangeCount: () => number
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
          `steps[${i}].kind must be fill, selectOption, click, hover, waitForSelector, waitForXhr, navigate or domSnapshot`,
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
  })
}

/**
 * HTML raw-text elements: the spec serializer never escapes their text, so text there is still live markup. Matched
 * against the opening tag that precedes a nonce occurrence in the serialized DOM.
 */
const RAW_TEXT_ELEMENT_RE =
  /^<(?:script|style|xmp|iframe|noembed|noframes|plaintext|noscript)[\s>/]/i

/**
 * Host fact over the serialized rendered DOM: the armed nonce sits in LIVE markup (inside a tag, or in a raw-text
 * element) rather than an escaped text node / comment. The serializer escapes `<` in text nodes, so an occurrence
 * whose nearest preceding `<` still has no `>` is inside a tag.
 */
function nonceInLiveMarkup(domHtml: string, nonce: string): boolean {
  for (let at = domHtml.indexOf(nonce); at !== -1; at = domHtml.indexOf(nonce, at + nonce.length)) {
    const open = domHtml.lastIndexOf('<', at)
    if (open === -1 || domHtml.startsWith('<!--', open)) continue
    if (open > domHtml.lastIndexOf('>', at)) return true
    if (RAW_TEXT_ELEMENT_RE.test(domHtml.slice(open, at))) return true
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

  const resolveUrl = (url: unknown, usage: string): string => {
    if (typeof url !== 'string' || url.length === 0) misuse('url must be a non-empty string', usage)
    assertNoForgedMintHandle(url, 'url')
    let abs: URL
    try {
      abs = new URL(url, base)
    } catch {
      return misuse('url is not a valid URL', usage)
    }
    if (abs.username || abs.password || !allowed.has(abs.origin)) {
      emitCounter('coding_prove.browser.origin_denied')
      misuse('url origin is outside the approved scope', usage, 'browser_origin_denied')
    }
    return abs.href
  }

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
      ...(signal ? { signal } : {}),
      ...(scratch ? { scratch } : {}),
    }).catch((err: unknown) => {
      if (err instanceof BrokerDenied) emitCounter('coding_prove.browser.broker_denied')
      throw brokerDeniedMisuse(err, target.href, entry === 'visit' ? VISIT_USAGE : SESSION_USAGE)
    })
    const nonce = valid.port.attestationNonce
    if (nonce !== undefined) {
      // A port that returned no attestor snapshot for an armed visit attested nothing (zero counters, no tuples).
      // Witness provenance is the first verified callback whose executing-context `runtimeOrigin` the host read from
      // the invoking frame (Seam Edge E7), never the page URL nor a frame-URL-derived origin; none = null.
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
      const stepUrls = steps.flatMap(s => (s.kind === 'navigate' ? [s.url] : []))
      custody.recordNavigation({
        navigatedUrls: [target.href, ...stepUrls, result.finalUrl],
        entry,
        // The armed nonce is plaintext here (handles resolved): the payload it rides reached live rendered markup.
        renderedMarkupCarriesNonce: nonceInLiveMarkup(result.domHtml, nonce),
        // Typed-in payloads (handles resolved) deliver the nonce as much as a navigated URL does.
        stepsCarryNonce: steps.some(
          s => (s.kind === 'fill' || s.kind === 'selectOption') && s.value.includes(nonce),
        ),
        persona: target.persona,
        roleTag: valid.role,
        attestationNonce: nonce,
        callback,
        callbackCount: a?.callbackCount ?? 0,
        // Every verified tuple (not just the first): the kernel judges each executing context's runtime origin.
        callbacks: Object.freeze((a?.callbacks ?? []).map(c => Object.freeze({ ...c }))),
        documentLoad: result.documentLoad ? plainDocumentLoad(result.documentLoad) : null,
        rejectedAttempts: a?.rejectedAttempts ?? 0,
        shortAlias: a?.shortAlias ?? { status: 'unattached' },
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
    async visit(persona: string, url: string, opts?: ProveBrowserVisitOptions) {
      const target = resolve(persona, url, VISIT_USAGE)
      const valid = visitOptionsOf(opts, VISIT_USAGE, resolveText)
      return navigate(target, 'visit', [], valid, o =>
        browserPort.visitPage(target.persona, target.href, o),
      )
    },
    async session(
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts?: ProveBrowserVisitOptions,
    ) {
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
