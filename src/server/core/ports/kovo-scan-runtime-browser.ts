// @closed-union
/** KovoScanRuntime port shapes: rendered-browser steps, attestation, visit results, and source leads (re-exported by `kovo-scan-runtime.ts`). */
import type { CanonicalOrigin } from './floor-and-load.ts'
import type { PageBundleArchive, RuntimeSharedPlaneBinding } from './kovo-scan-runtime-proof.ts'

/** One interactive step of a rendered browser session (selectors are CSS; values never leave the browser). */
export type RuntimeBrowserStep =
  | { readonly kind: 'click'; readonly selector: string }
  /** Pointer hover over the element (tooltip / mouseover-rendered DOM). */
  | { readonly kind: 'hover'; readonly selector: string }
  | { readonly kind: 'fill'; readonly selector: string; readonly value: string }
  | { readonly kind: 'waitForSelector'; readonly selector: string; readonly timeoutMs?: number }
  | { readonly kind: 'selectOption'; readonly selector: string; readonly value: string }
  | { readonly kind: 'waitForXhr'; readonly urlPattern?: string; readonly timeoutMs?: number }
  /** Same-page navigation to an absolute in-scope URL. */
  | { readonly kind: 'navigate'; readonly url: string }
  /** Full rendered DOM written to the visit's scratch dir (requires {@link RuntimeBrowserVisitOptions.scratch}). */
  | { readonly kind: 'domSnapshot' }
  /** In-memory screened upload into one `<input type="file">` (never a host path); see {@link RuntimeBrowserInputFile}. */
  | {
      readonly kind: 'setInputFiles'
      readonly selector: string
      readonly files: readonly RuntimeBrowserInputFile[]
    }

/** One in-memory upload file: basename-only name, RFC 6838 media type, and UTF-8 text or canonical base64 bytes. */
export interface RuntimeBrowserInputFile {
  readonly name: string
  readonly mimeType: string
  readonly content: string
  readonly encoding: 'utf8' | 'base64'
}

/** Host scratch dir a visit persists its HAR JSONL / DOM snapshots into, plus the container-visible twin. */
export interface RuntimeBrowserScratch {
  readonly dir: string
  readonly containerDir: string
  /** Run-shared plane every captured frame's request template is appended to (`<shared>/wire-index.jsonl`). */
  readonly shared: RuntimeSharedPlaneBinding
  /** The round's run-shared bundle archive: every in-scope script chunk the visit loads is persisted into it. */
  readonly bundles: PageBundleArchive
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

export interface RuntimeBrowserVisitOptions {
  /** Wall-clock bound of the whole visit; the lease is torn down when it fires. */
  readonly timeoutMs?: number
  /** Request host-minted isolated-world execution attestation (C-8) for this visit. */
  readonly attest?: boolean
  /** Caller cancellation (e.g. the proof round); aborting tears the browser lease down. */
  readonly signal: AbortSignal | undefined
  /** Persist every captured wire frame (`<visitId>.jsonl`) and DOM snapshot under this scratch dir. */
  readonly scratch?: RuntimeBrowserScratch
}

/**
 * Scrubbed request-body template of one wire-tapped browser request: the value-free decoded argument `shape` and the
 * exact-scrubbed + key-redacted body `preview` (bounded by the WireTap's frame capture budget; `truncated` when cut).
 */
export interface RuntimeBrowserRequestBody {
  readonly mediaType: string
  readonly shape: string | null
  readonly preview: string
  readonly truncated: boolean
}

/**
 * A same-origin XHR/fetch exchange the rendered page issued (wire-tap), secret-scrubbed. When the visit captured wire
 * frames (bound scratch) it also carries the request template: the codec-decoded `operationKey`
 * (`METHOD path[#<protocol opId>]`) + `transport`, every request header NAME with only allowlisted protocol header
 * values (all other values, and every credential-bearing one, are `[redacted]`), and the scrubbed `requestBody`.
 */
export interface RuntimeBrowserExchange {
  readonly method: string
  readonly url: string
  readonly status: number | null
  readonly mediaType?: string
  readonly bodyPreview?: string
  readonly operationKey?: string
  readonly transport?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: RuntimeBrowserRequestBody
}

export interface RuntimeBrowserStepOutcome {
  /** The requested step's canonical camelCase `kind`, echoed verbatim. */
  readonly kind: RuntimeBrowserStep['kind']
  readonly ok: boolean
  readonly detail?: string
  /** Container-visible scratch path of a `domSnapshot` step's rendered DOM. */
  readonly path?: string
}

/**
 * Install receipt of the C-8 host binding on the visit's own page, before any page script ran. A `failed` page could
 * not have reported a callback, so its silence is never a clean observation.
 */
export type RuntimeBrowserBindingAttachment =
  | { readonly kind: 'attached' }
  | {
      readonly kind: 'failed'
      readonly reason: 'never_attached' | 'no_cdp_session' | 'install_rejected'
      readonly detail: string
    }

/** Host C-8 attestor snapshot of one armed visit (`BrowserExecutionAttestation` minus the nonce + sink tags). */
export interface RuntimeBrowserAttestation {
  /** Whether the host binding was really installed on the visit's page (host-observed, never assumed). */
  readonly binding: RuntimeBrowserBindingAttachment
  readonly verified: boolean
  readonly callbackCount: number
  readonly rejectedAttempts: number
  /** Origin of the frame that presented the nonce; `null` when none did. */
  readonly frameOrigin: string | null
  /** Host clock of the callback `frameOrigin` came from (else the first verified one); `null` when none arrived. */
  readonly attestedAtMs: number | null
  /**
   * Every verified callback's scrubbed `(frameUrl, runtimeOrigin)` tuple in arrival order, up to the attestor's sink
   * ceiling (`callbackCount > callbacks.length` marks the overflow).
   */
  readonly callbacks: readonly RuntimeBrowserAttestedCallback[]
  /** Whether the visit's C-8 short alias was installed. */
  readonly shortAlias: RuntimeBrowserShortAlias
  /** Calls presenting another armed nonce of the run (never counted in `rejectedAttempts`), by ledger standing. */
  readonly priorNonceCalls: RuntimeBrowserPriorNonceCalls
}

/**
 * Settled-nonce ledger tally of one visit's calls that presented ANOTHER armed nonce of the same run (a prior round's
 * stored variant input): `settled` ones carry the latest ledger settle clock among them; `unsettled` = that nonce's visit
 * was still in flight when the call arrived (concurrent custody: a clean twin then fails closed as a quiesce breach).
 */
export interface RuntimeBrowserPriorNonceCalls {
  readonly settled: number
  readonly unsettled: number
  readonly latestSettledAtMs: number | null
}

/** Binding a verified C-8 callback came through: the long binding or the run's 2-char template-only alias. */
export type RuntimeBrowserBindingChannel = 'isolated_binding' | 'isolated_short_binding'

/** Whether the run's 2-char C-8 alias was installed on the visit's page beside the long binding. */
export type RuntimeBrowserShortAlias = { readonly status: 'unattached' | 'intact' }

/** One verified C-8 callback: invoking frame URL + the executing context's host-read `self.origin`. */
export interface RuntimeBrowserAttestedCallback {
  readonly frameUrl: string
  /** `null` only when the binding source exposed no frame to read (never for a real Playwright frame). */
  readonly runtimeOrigin: string | null
  readonly attestedAtMs: number
  readonly channel: RuntimeBrowserBindingChannel
}

/** One brokered WireTap document hop of the visit's top-level navigation. */
export interface RuntimeBrowserDocumentHop {
  readonly url: string
  readonly status: number
  /**
   * The run recorder's sealed id of the WireTap exchange that served this hop (the `exchangeRef` a causal producer
   * cites); absent when the visit had no run recorder. Never fabricated: only a recorded exchange carries one.
   */
  readonly exchangeId?: string
  /**
   * Lowercased names of the persona headers the broker left out of this hop, which carried none of the persona's
   * credentials: a browser sends only cookies when it loads a document. Absent = none were left out.
   */
  readonly withheldPersonaHeaders?: readonly string[]
}

/**
 * Host facts of a visit's document-referenced passive subresource gate: the first brokered document's byte size, every
 * origin a subrequest was refused to (with its count), and each third-party `<script src>` / stylesheet the gate served
 * with the SHA-256 of its pinned bytes (identical across a round's probe and control visits).
 */
export interface RuntimeBrowserSubresources {
  readonly documentBytes: number | null
  readonly denied: readonly { readonly origin: string; readonly count: number }[]
  readonly pinned: readonly { readonly href: string; readonly sha256: string }[]
  /** Changes of data that the page wanted to make in the lab's Firestore and that did not leave: why, and how often. */
  readonly heldBack: readonly { readonly reason: string; readonly count: number }[]
  /**
   * Best-effort CDP `Network.requestWillBeSent` initiator split (`parser` / `script` / `other`) of the requests Chromium
   * issued to each refused origin; measurement only (gates nothing), absent when the page exposed no CDP channel.
   */
  readonly deniedInitiators?: readonly {
    readonly origin: string
    readonly parser: number
    readonly script: number
    readonly other: number
  }[]
}

/**
 * The visit's top-level document load as the WireTap brokered it: the requested URL, each native 3xx hop Chromium
 * followed (documents keep their redirects), and the final document's URL + status. Secret-scrubbed.
 */
export interface RuntimeBrowserDocumentLoad {
  readonly url: string
  readonly finalUrl: string
  readonly status: number
  /** Every hop in order: the requested URL first, the rendered (non-3xx or unfollowed) document last. */
  readonly hops: readonly RuntimeBrowserDocumentHop[]
}

/**
 * Host-observed hydration outcome of one isolated visit (relayed verbatim from the visit's structural quiescence):
 * `quiesced` = a full DOM idle cycle with zero in-flight requests; `dom_idle_network_unobserved` = the DOM went idle but
 * the host could not watch the page's requests (`reason`); `budget_exhausted` = the visit budget closed first
 * (`inflightRequests` still pending), so the page was never observed settled; `unreadable` = the cycle read failed.
 */
export type RuntimeBrowserHydration =
  | {
      readonly kind: 'quiesced'
      readonly cycles: number
      readonly elapsedMs: number
    }
  | {
      readonly kind: 'dom_idle_network_unobserved'
      readonly cycles: number
      readonly reason: string
      readonly elapsedMs: number
    }
  | {
      readonly kind: 'budget_exhausted'
      readonly cycles: number
      readonly inflightRequests: number
      readonly elapsedMs: number
    }
  | { readonly kind: 'unreadable'; readonly reason: string; readonly elapsedMs: number }

/**
 * Node-bound CDP CSP telemetry (`Audits.issueAdded`): `nonceNodeBlocked` counts ONLY enforced violations whose
 * violating DOM node itself (attributes / own text) carries the visit's minted attestation nonce; `unresolved` counts
 * node reads that failed or were still pending when the visit budget closed. Telemetry only: never proof.
 */
export type BrowserCspTelemetry =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'unavailable'; readonly reason: string }
  | {
      readonly kind: 'observed'
      readonly issues: number
      readonly nonceNodeBlocked: number
      readonly unresolved: number
    }

/** Whether the whole rendered DOM holds the visit's armed nonce, and the redacted markup around it (`<nonce>` for it). */
export type RuntimeBrowserNonceDom =
  | { readonly kind: 'found'; readonly excerpt: string }
  | { readonly kind: 'not_found' }

/** Rendered (post-JS) page state from a real broker-proxied browser visit; zero credential material. */
export interface RuntimeBrowserVisitResult {
  readonly status: number | null
  readonly finalUrl: string
  readonly title: string
  /** Redacted rendered DOM HTML; `domText` is the same value under its legacy name. */
  readonly domText: string
  readonly domHtml: string
  /** True when the registered DOM snapshot ceiling clipped `domHtml` (the rendered page is longer). */
  readonly domHtmlTruncated: boolean
  /** The armed nonce in the WHOLE rendered DOM, read before `domHtml` was clipped; absent = the host did not look. */
  readonly nonceDom?: RuntimeBrowserNonceDom
  /** CSP violations of the armed visit; absent = no armed isolated visit watched them. Never proof. */
  readonly csp?: BrowserCspTelemetry
  /** XHR records the script does not see: report-window overflow plus records outside the approved origins. */
  readonly exchangesOmitted: number
  readonly exchanges: readonly RuntimeBrowserExchange[]
  readonly console: readonly { readonly type: 'error' | 'warning'; readonly text: string }[]
  readonly steps: readonly RuntimeBrowserStepOutcome[]
  /** True ONLY when the host attestation binding received the visit's exact host-minted nonce. */
  readonly c8Attested: boolean
  /**
   * Host attestor counters of an attestation-armed visit (relayed verbatim from the binding, never synthesised from
   * `c8Attested`); `null` when the visit armed no attestation.
   */
  readonly c8Attestation: RuntimeBrowserAttestation | null
  /** WireTap-brokered top-level document load; absent when no brokered exchange matched the requested URL. */
  readonly documentLoad?: RuntimeBrowserDocumentLoad
  /** Passive subresource gate facts; absent when the port drove no isolated scoped-browser visit. */
  readonly subresources?: RuntimeBrowserSubresources
  /**
   * The visit's hydration quiescence outcome (every visit is an isolated scoped-browser visit): only a `quiesced` visit
   * was observed settled, so only there is a silent binding (zero callbacks) evidence of absence.
   */
  readonly hydration: RuntimeBrowserHydration
  /**
   * Lossless redacted wire frames of the visit (one JSONL record per frame), when a scratch dir was bound, plus the
   * run-shared append-only wire index (`/kovo-shared/wire-index.jsonl`) every frame's request template joined.
   */
  readonly har?: { readonly path: string; readonly frames: number; readonly wireIndex: string }
}

/** The facts every source lead carries. */
interface SourceLeadFacts {
  readonly workerId: string
  /** The emitting session's role (`root` / `child`), or `host`. */
  readonly mode: string
  /** The emitting worker's area. */
  readonly area: string
  /** The `kovo-board lead` hand-off area; `null` for a final reply. */
  readonly targetArea: string | null
  /** The origin serving `route`; `null`: the lead names none, so its route alone decides. */
  readonly origin: CanonicalOrigin | null
  /** The exact operation the lead names (`METHOD /path/template`); `null` when it names none (or a final reply). */
  readonly route: string | null
  /** The path as the worker posted it, ids unfolded (`route` folds them); `null`: the lead is known by `route` alone. */
  readonly routePath: string | null
  /** The oracle id the lead names; `null` when it names none. */
  readonly oracle: string | null
  readonly text: string
}

/**
 * Who wrote a board lead's text. Every `SwarmBoard.postLead` names it: a host note posted under a worker's id is never
 * read as that worker's finding.
 */
export type LeadAuthorship =
  | { readonly kind: 'model_authored' }
  /** A shared-explore write the host refused before the wire (`[refused_write]`). */
  | { readonly kind: 'host_refused_write' }

/**
 * One coding-swarm source lead (a worker's `kovo-board lead` post or a child's final text reply) handed to the host's
 * durable run board at emission time, so it outlives the in-memory `SwarmBoard` / worker pool teardown.
 */
export type RuntimeSourceLead =
  | (SourceLeadFacts & {
      readonly source: 'board_lead'
      /** The lead's number on the run's in-memory board. */
      readonly boardSeq: number
      /** The unrouted lead this one routes (`kovo-board attach`): its durable row takes the route. `null`: a new lead. */
      readonly attachedFrom: number | null
    })
  | (SourceLeadFacts & {
      /**
       * `wire_fact`: a host-authored lead for one bound wire anomaly of the run's route ledger. `refused_write`: the
       * host's note of a refused shared-explore write. Neither is a model's claim, so no source review reads one.
       */
      readonly source: 'final_reply' | 'wire_fact' | 'refused_write'
    })
