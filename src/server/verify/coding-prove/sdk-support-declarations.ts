/**
 * Supporting `Kovo*` request / response / browser / ws / bind type declarations of `kovo.d.ts` (`layer: verify`), the
 * `supportDeclarations` text of `SDK_SURFACE_SPEC` (`sdk-surface-spec.ts`). Documentation only.
 */
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import { ARRAY_SLOTS, PROBE_SLOT } from './prove-explicit-binding-keys.ts'
import { PROVE_OWN_SLOTS } from './prove-prove-roles.ts'
import { PROVE_TWIN_KINDS, PROVE_WITNESS_KINDS } from './prove-sealed-round-facts.ts'
import { AUTH_HANDSHAKE_FAILURE_REASONS, unionOf } from './sdk-surface-types.ts'
import {
  KOVO_EVENT_SOURCE_DECLARATIONS,
  KOVO_WEB_PLATFORM_DECLARATIONS,
} from './sdk-web-platform-spec.ts'

const BIND_PARAM_TYPES = {
  path: 'string | readonly string[]',
  string: 'string',
  object: 'Record<string, unknown>',
  json: 'unknown',
} as const
/** `kovo.bind` slot / param declarations rendered from the binder's own key tables (one source of truth). */
const KOVO_BIND_ARRAY_LINES = [...ARRAY_SLOTS.keys()]
  .map(k => `  ${k}?: readonly KovoExchangeRef[]`)
  .join('\n')
const KOVO_BIND_PARAM_LINES = [...CONFIGURE_PARAM_KINDS]
  .map(([k, kind]) => `  ${k}?: ${BIND_PARAM_TYPES[kind]}`)
  .join('\n')

/**
 * `SDK_SURFACE_SPEC.supportDeclarations`; `nonSlotRoles` = the `KovoExchangeRole` tags that are no single `kovo.bind`
 * slot.
 */
export const renderSupportDeclarations = (nonSlotRoles: readonly string[]): string => `
/** Opaque \`__KOVO_MINT_<hex>__\` handle (formatted canaries: the value itself); the host substitutes on the wire. */
type KovoMintHandle = string
interface KovoHttpOptions {
  method?: string; headers?: Record<string, string | number | boolean>
  query?: Record<string, string | number | boolean> | URLSearchParams | FormData
  cookies?: Record<string, string | number | boolean>
  /** Exactly one body carrier: body | json | form | bodyBase64 | multipart. A non-string \`body\` is encoded by the host:
   *  URLSearchParams url-encoded, FormData as multipart/form-data, Blob / ArrayBuffer / any view as bytes, other objects
   *  as JSON. */
  body?: string | number | boolean | object | null; json?: unknown
  /** Url-encoded (a FormData File entry throws: use \`body\`); a \`null\` / \`undefined\` field is omitted. */
  form?: Record<string, string | number | boolean | readonly (string | number | boolean)[] | null | undefined> | URLSearchParams | FormData | null
  bodyBase64?: string
  /** Each part: text (\`value\`, or \`content\`) or canonical base64 bytes (\`base64\`, or \`contentBase64\`). */
  multipart?: ReadonlyArray<{
    name: string; value?: string; content?: string; base64?: string; contentBase64?: string; filename?: string; contentType?: string
  }>
  /** Do not send the target Origin header. */
  skipOrigin?: boolean
  /**
   * Host anti-forgery binding. Default \`'auto'\`: on a mutation the host binds the persona jar's CSRF token (header
   * and/or form / JSON / multipart field) plus same-origin Origin / Referer, so a script that writes no token may still
   * send a valid one (trace \`host:[...]\` lists the header names the host added). \`'omit'\`: the request goes out
   * exactly as written; every csrf_bypass \`probe\` slot needs it (a host-bound probe settles as carrying a valid
   * token).
   */
  csrf?: 'auto' | 'omit'
  /** Return a \`429\` as it is and never wait out its \`Retry-After\`: for a script that measures the target's limiter. */
  raw429?: boolean
}
${KOVO_WEB_PLATFORM_DECLARATIONS}
/** \`user.fetch\` for a persona named by argument: \`kovo.http(owner, '/x', { method: 'POST', json })\`. The url may carry
 *  the method (\`'POST /x'\`); \`(persona, { url, ... })\` and \`({ persona, url, ... })\` are the same call. */
interface KovoHttp {
  (persona: KovoPersonaRef, url: string | URL, init?: KovoFetchInit): Promise<KovoResponse>
  (persona: KovoPersonaRef, req: KovoFetchInit & { url: string }): Promise<KovoResponse>
  (req: KovoFetchInit & { url: string; persona: KovoPersonaRef }): Promise<KovoResponse>
}

/** \`kovo.sync\` arms: thunks that each issue exactly one request; responses in index order. */
type KovoSync = (thunks: ReadonlyArray<() => Promise<KovoResponse>>) => Promise<KovoResponse[]>
/** One host-custodied cookie jar. */
interface KovoJar {
  /** \`kovo.diff\` attributes by jar. \`csrf\` defaults to \`'auto'\` (\`anon\` too: its own jar's token). */
  fetch(url: string | URL, init?: KovoFetchInit): Promise<KovoResponse>
}
/** One \`kovo.users\` entry: its persona view (the only keys JSON sees) plus brokered capabilities bound to it. */
interface KovoUser extends KovoPersona, KovoJar {
  secret(slot: string): string
  /**
   * Fresh host sign-in in its own jar, resolved as a NEW user: a \`kovo.users\` entry replays that persona's vault login
   * (generation \`<id>#g<n>\`); \`{ label, steps }\` runs script-built OAuth / OIDC / SSO steps (redirects followed inside
   * \`kovo.origins\`; persona \`auth-handshake:<label>\`, \`tenant\` = the IdP-attested principal or \`null\`). Rejects
   * with a \`KovoLoginError\` when no session was established; the script never sees a cookie, token or secret.
   */
  loginAs(target: KovoUser | KovoLoginFlow): Promise<KovoUser>
  /** \`loginAs\` of this user's own login, never re-minted: once the target ends that session its requests return 401. */
  freshSession(): Promise<KovoUser>
  /**
   * Standard \`EventSource\` over this user's jar: \`new owner.EventSource('/events')\` captures ONE bounded stream and
   * replays its events in order (\`open\`, \`message\` / named events), then the stream ends: \`readyState\` CLOSED plus
   * one \`error\` event, never a reconnect. Collect with \`es.onmessage\` and settle on \`es.onerror\`.
   */
  readonly EventSource: {
    new (url: string | URL, init?: { withCredentials?: boolean }): KovoEventSource
    readonly CONNECTING: 0; readonly OPEN: 1; readonly CLOSED: 2
  }
}
${KOVO_EVENT_SOURCE_DECLARATIONS}
interface KovoUsers {
  readonly owner: KovoUser | undefined; readonly outsider: KovoUser | undefined; readonly peer: KovoUser | undefined
  readonly admin: KovoUser | undefined
  /** Always present: the unauthenticated \`anonymous\` entry every run carries. */
  readonly anon: KovoUser; readonly all: readonly KovoUser[]
  /**
   * This round's disposable account: host-minted \`ephemeralEmail\` / \`ephemeralPassword\` placeholders, substituted
   * only in header / body carriers of \`loginAs\` flow steps and \`newPage\` fills (never a url), masked on every
   * response; a raw \`kovo.http\` carrying one fails closed. Round-owned: round 2 gets a new account, round end retires
   * it; a \`429\` on a step carrying it retires it (\`secret_retired\`) and the next call returns a fresh one. A
   * rate-limit proof (\`anti_abuse_parity\`, \`app_stated_limits\`, \`xff_ratelimit_bypass\`) keeps one account for both
   * rounds: never rotated.
   */
  disposable(): { readonly email: string; readonly password: string }
  /**
   * This round's vault pool user (closed registration: operator-provisioned \`round_owned_disposable\` personas): a full
   * \`KovoUser\` whose credentials never leave the vault, held by this round alone and retired at its end (round 2
   * rotates to the next pool user; a rate-limit proof keeps round 1's, even after a \`429\`). Never in
   * \`kovo.personas\` / \`all\`; \`undefined\` when no pool user is configured or left.
   */
  readonly disposableUser: KovoUser | undefined
}

/** A persona id or the \`KovoUser\` itself (\`kovo.user('alice')\`). */
type KovoPersonaRef = KovoPersonaId | KovoUser
/** The closed \`kovo.users\` slot names \`kovo.user\` also takes. */
type KovoUserSlot = 'owner' | 'outsider' | 'peer' | 'admin' | 'anon'
interface KovoPersona {
  readonly id: string; readonly tenant: string | null; readonly role: string | null; readonly authenticated: boolean
  /** Host-declared role rank (higher outranks); \`null\` when undeclared and for \`anonymous\`. */
  readonly rank: number | null
  /** Operator role label / notes (host-redacted, informational, never a rank); \`null\` when undeclared. */
  readonly label: string | null
  /** Host custody policy: \`recon_only\` | \`shared_any\` | \`prove_lane\` | \`round_disposable_pool\`. */
  readonly custody: 'recon_only' | 'shared_any' | 'prove_lane' | 'round_disposable_pool'
  /** Explore (\`kovo.round === 0\`) sends ONLY \`true\` personas; \`kovo.user(id)\` on \`false\` throws
   *  \`persona_reserved_for_prove\` (send as it inside \`kovo.prove(...)\`: a proof round). */
  readonly exploreSendable: boolean
  /** Host-sealed planted rows it owns (a count only); \`0\` = mint a fresh owner canary for it. */
  readonly plantedRowCount: number
}

interface KovoFetchPageBundlesResult {
  readonly status: number; readonly pagePath: string; readonly bodyTruncated: boolean
  readonly bundleUrls: readonly string[]
  readonly fetchedBundles: number; readonly omittedBundles: number
  readonly skippedCrossOrigin: number; readonly inlineScripts: number
  readonly bundles: ReadonlyArray<{ url: string; status: number; bytes: number; bodyTruncated: boolean }>
  readonly matches: ReadonlyArray<{ url: string; index: number; snippet: string; bodyTruncated: boolean }>
  readonly omittedMatches: number
  readonly [key: string]: unknown
}

type KovoBrowserStep =
  | { kind: 'fill' | 'selectOption'; selector: string; value: string; timeoutMs?: number }
  | { kind: 'click' | 'hover'; selector: string; timeoutMs?: number }
  | { kind: 'waitForSelector'; selector: string; timeoutMs?: number }
  | { kind: 'waitForXhr'; urlPattern?: string; timeoutMs?: number }
  | { kind: 'navigate'; url: string; timeoutMs?: number }
  /** In-memory upload into one \`<input type="file">\` (basename names; utf8 text or canonical base64 bytes). */
  | {
      kind: 'setInputFiles'; selector: string; timeoutMs?: number
      files: ReadonlyArray<{ name: string; mimeType: string; content: string; encoding: 'utf8' | 'base64' }>
    }
  | { kind: 'domSnapshot'; timeoutMs?: number }

/** Rendered (post-JS) page state; zero credential material. */
interface KovoBrowserVisitResult {
  readonly status: number | null; readonly finalUrl: string; readonly title: string
  /** Redacted rendered DOM HTML (\`domText\` is the legacy alias); \`domHtmlTruncated\`: a size ceiling clipped it. */
  readonly domHtml: string; readonly domText: string; readonly domHtmlTruncated: boolean
  /** XHR records not listed in \`exchanges\` (report-window overflow + off-scope origins); never a silent drop. */
  readonly exchangesOmitted: number
  /** Same-origin XHR / fetch exchanges the page issued (scrubbed request templates). */
  readonly exchanges: ReadonlyArray<{ method: string; url: string; status: number | null; [key: string]: unknown }>
  readonly console: ReadonlyArray<{ readonly type: 'error' | 'warning'; readonly text: string }>
  /** One outcome per requested step; \`kind\` echoes the step's camelCase \`kind\`. */
  readonly steps: ReadonlyArray<{ kind: KovoBrowserStep['kind']; ok: boolean; detail?: string; path?: string }>
  /** True ONLY when the attestation binding received this visit's host-minted nonce. */
  readonly c8Attested: boolean
  /** Host attestor counters of an armed visit (\`null\` when unarmed), relayed verbatim. */
  readonly c8Attestation: {
    /** Was the attestation binding installed on the page? Silence on a \`failed\` one proves nothing. */
    readonly binding: { readonly kind: 'attached' } | { readonly kind: 'failed'; readonly reason: string; readonly detail: string }
    readonly verified: boolean; readonly callbackCount: number; readonly rejectedAttempts: number
    readonly frameOrigin: string | null; readonly attestedAtMs: number | null
    /** Each verified callback's invoking frame URL + host-read executing-context origin, in arrival order. */
    readonly callbacks: ReadonlyArray<{
      readonly frameUrl: string; readonly runtimeOrigin: string | null; readonly attestedAtMs: number
    }>
  } | null
  /** Top-level document load as brokered: requested URL, each native 3xx hop, final URL + status; absent when unbrokered. */
  readonly documentLoad?: {
    readonly url: string; readonly finalUrl: string; readonly status: number
    readonly hops: ReadonlyArray<{ readonly url: string; readonly status: number }>
  }
  readonly har?: { readonly path: string; readonly frames: number; readonly wireIndex: string }
  /** Did the page settle? Only \`quiesced\` was observed settled: a silent binding (0 callbacks) proves nothing otherwise. */
  readonly hydration:
    | { readonly kind: 'quiesced'; readonly cycles: number; readonly elapsedMs: number }
    | { readonly kind: 'dom_idle_network_unobserved'; readonly cycles: number; readonly reason: string; readonly elapsedMs: number }
    | { readonly kind: 'budget_exhausted'; readonly cycles: number; readonly inflightRequests: number; readonly elapsedMs: number }
    | { readonly kind: 'unreadable'; readonly reason: string; readonly elapsedMs: number }
}

/** Unknown keys are rejected; \`role\` (the browser_exec settlement slot) needs \`attestationNonce\`. */
interface KovoBrowserVisitOptions {
  attest?: boolean
  /** A \`kovo.mint('browserExecNonce')\` handle (host-tracked) or >= 16 unpredictable chars; implies attest. */
  attestationNonce?: string
  role?: 'probe' | 'control'
  timeoutMs?: number
}

interface KovoBrowser {
  visit(persona: KovoPersonaRef, url: string, opts?: KovoBrowserVisitOptions): Promise<KovoBrowserVisitResult>
  session(
    persona: KovoPersonaRef,
    url: string,
    steps: readonly KovoBrowserStep[],
    opts?: KovoBrowserVisitOptions,
  ): Promise<KovoBrowserVisitResult>
}

/** Exactly \`{ binaryBase64 }\` = one binary (opcode 0x2) frame of the decoded bytes; any other value is a text frame. */
type KovoWsMessage = unknown | { binaryBase64: string }

interface KovoWsRequest {
  url: string; protocol?: string; headers?: Record<string, string>
  /** Cross-site upgrade \`Origin\`: only a \`kovo.mint('corsCanaryOrigin')\` value (else refused). Default: target origin. */
  origin?: string
  /** Connect query params, URL-encoded onto the same-origin upgrade URL (mint handles resolved). */
  query?: Record<string, string>
  initMessage?: KovoWsMessage; subscribeMessage?: KovoWsMessage; messages?: KovoWsMessage[]
  /** Stop a GraphQL-over-WS subscription after its first \`next\`. */
  untilFirstNext?: boolean
  timeoutMs?: number
}

interface KovoWsOutcome {
  readonly connected: boolean; readonly upgradeStatus: number | null; readonly subprotocol: string | null
  /** \`opcode: 'binary'\` frames carry base64 \`data\`. */
  readonly frames: ReadonlyArray<{
    readonly direction: 'sent' | 'received'; readonly opcode: 'text' | 'binary'; readonly data: string
  }>
  readonly closeCode: number | null; readonly error: string | null
  readonly graphqlWs: { readonly acked: boolean; readonly nextCount: number; readonly [key: string]: unknown } | null
  /** The broker cut the capture: \`truncatedFrames\` / \`truncatedBytes\` were left out (never silently). */
  readonly captureTruncated: boolean; readonly truncatedFrames: number; readonly truncatedBytes: number
  readonly originAttestation:
    | { readonly kind: 'same_origin' } | { readonly kind: 'host_minted_cross_site'; readonly canaryOrigin: string } | null
  /** Pass to \`kovo.bind\` (\`kovo.bind({ probe: conv })\`). */
  readonly exchangeId: string
}

interface KovoWs {
  (persona: KovoPersonaId, urlOrReq: string | KovoWsRequest): Promise<KovoWsOutcome>
  (persona: KovoPersonaId, url: string, opts: Omit<KovoWsRequest, 'url'>): Promise<KovoWsOutcome>
  (req: KovoWsRequest & { persona?: KovoPersonaId }): Promise<KovoWsOutcome>
}

/** Explore: persistent across explore rounds; --prove: a round-local view of the frozen explore snapshot. */
interface KovoState {
  get(key: string): unknown; set(key: string, value: unknown): void; del(key: string): boolean
  keys(): string[]; all(): Record<string, unknown>
}

/** \`kovo.diff\` phases; every callback but \`setup\` receives what \`setup\` returned. */
interface KovoDiffOptions<S> {
  setup?: () => S | Promise<S>
  observe?: (setup: Awaited<S>) => unknown
  control?: KovoDiffArm<S>
  probe: KovoDiffArm<S>
}
type KovoDiffArm<S> = (setup: Awaited<S>) => unknown
/** \`setup\`: what \`setup\` returned (\`undefined\` without one); each arm's attributed response. */
interface KovoDiffResult<S> {
  readonly setup: Awaited<S>; readonly control: KovoResponse; readonly probe: KovoResponse
}
/** Without a \`control\` arm: the host-synthesized negative controls alone, so \`control\` is \`null\`. */
interface KovoDiffHostControlResult<S> {
  readonly setup: Awaited<S>; readonly control: null; readonly probe: KovoResponse
}

/** A recorded arm (response / exchange id) or a thunk the host runs in causal order (it gets \`setup\`'s value). */
type KovoExchangeOrThunk = KovoExchangeRef | ((setup: any) => unknown)
/** A physically distinct transducer or an irreducible clean-twin disambiguator (never needed for plain HTTP proofs). */
interface KovoProveWitness { readonly kind: ${unionOf(PROVE_WITNESS_KINDS)} }
/** The \`kovo.bind\` slots \`kovo.prove\` has no key of its own for. */
type KovoProveRoles = {
  readonly [K in Exclude<KovoBindSlot, ${unionOf(PROVE_OWN_SLOTS)}>]?: KovoExchangeRef
}
/** \`kovo.prove\`: host order \`control < before < probe < after\`; thunks run there, recorded arms must sit there. */
interface KovoProveInput {
  readonly probe: KovoExchangeOrThunk
  readonly control?: KovoExchangeOrThunk
  /** Preparation: a recorded write, or a thunk the host runs first (an owner-canary write binds \`victimSetup\`). */
  readonly setup?: KovoExchangeRef | (() => unknown)
  /** Owner readback the host runs right before and after a probe thunk. */
  readonly observe?: (setup: any) => unknown
  /** Owner readback right before the probe (a thunk needs a probe thunk). */
  readonly before?: KovoExchangeOrThunk
  /** Owner readback right after the probe (a recorded one needs a recorded probe). */
  readonly after?: KovoExchangeOrThunk
  /** Settlement params (\`kovo.bind({ params })\`), or a thunk the host calls with \`setup\`'s value before the control. */
  readonly params?: KovoBindParams | ((setup: any) => KovoBindParams | Promise<KovoBindParams>)
  /** Other settlement slots, each an already recorded response / exchange id (never a thunk). */
  readonly roles?: KovoProveRoles
  readonly witness?: KovoProveWitness | KovoProveWitness['kind']
  /** Host twins on fresh target copies (thunks only; \`setup\`'s last request is each twin's fresh state); a plain
   * \`kovo.sync\` probe needs none. */
  readonly twins?: ${unionOf(PROVE_TWIN_KINDS)}
  /** \`twins: 'prerequisite'\`: the step the \`control\` (terminal) thunk requires, run before it in the control twin. */
  readonly prerequisite?: (setup: any) => unknown
}
/** \`kovo.control\` options. */
interface KovoControlOptions {
  /** Owner readback the host runs right before and after the control (one request each; it fills no slot). */
  readonly observe?: KovoProveInput['observe']
}
/** \`kovo.probe\` options: the \`kovo.prove\` keys a block script still passes. */
interface KovoProbeOptions {
  /** Owner readback the host runs right before and after the probe. */
  readonly observe?: KovoProveInput['observe']
  /** Owner readback right before / right after the probe alone (never beside \`observe\`). */
  readonly before?: KovoProveInput['before']
  readonly after?: KovoProveInput['after']
  readonly witness?: KovoProveInput['witness']
  readonly params?: KovoProveInput['params']
  /** Send every request of the phase as \`KovoHttpOptions.raw429\` does. */
  readonly raw429?: boolean
}
/** Each marked arm's response (\`null\`: not marked). */
interface KovoProveResult {
  readonly probe: KovoResponse; readonly control: KovoResponse | null
  readonly before: KovoResponse | null; readonly after: KovoResponse | null
}

/** \`kovo.settle\` options: the window (ms) and \`until\`, a stop-hint that must send no request. */
interface KovoSettleOptions<R> { windowMs?: number; until?: (value: R) => boolean | Promise<boolean> }
/** \`kovo.settle\`: why the poll stopped, its clamped budget, and every read (callback value) in issue order. */
interface KovoSettleResult<R> {
  readonly outcome: 'converged' | 'until_met' | 'budget_exhausted' | 'aborted'
  readonly budgetMs: number
  readonly reads: ReadonlyArray<{ readonly atMs: number; readonly digest: string; readonly value: R }>
}

/** One \`loginAs\` external-flow step: a request the host sends (redirects followed in scope) and what it captures. */
interface KovoLoginStep {
  request: { method: string; url: string; headers?: Record<string, string>; body?: string }
  capture?: KovoAuthCapture | readonly KovoAuthCapture[]
}
type KovoAuthCapture =
  | { kind: 'set_cookie' }
  | { kind: 'json_leaf'; path: readonly string[]; carrier: { kind: 'bearer' } | { kind: 'header'; name: string } }
  | { kind: 'id_token'; path: readonly string[] }
interface KovoLoginFlow { label: string; steps: readonly KovoLoginStep[] }
/** A \`loginAs\` rejection: the closed failure \`code\` and deciding wire status; \`message\` lists the masked hops. */
interface KovoLoginError extends Error {
  readonly code: ${unionOf(AUTH_HANDSHAKE_FAILURE_REASONS)}
  readonly status: number | null
}

/** An exchangeId, a \`kovo.http\` response or a \`kovo.ws\` conversation of this round. */
type KovoExchangeRef = string | KovoResponse | KovoWsOutcome

/** The known settlement param keys; path params take a pointer, dotted path or segments. */
interface KovoBindParamKeys {
${KOVO_BIND_PARAM_LINES}
}
/** Settlement params (\`params\`, or the same known keys top-level on \`kovo.bind\`). */
interface KovoBindParams extends KovoBindParamKeys { [key: string]: unknown }

/** Every single-exchange \`kovo.bind\` slot: each settlement role tag but the control / array / host tags. */
type KovoBindSlot = Exclude<KovoExchangeRole, ${unionOf(nonSlotRoles)}>
/** The slot a named \`kovo.control\` fills: any single slot but the probe's own. */
type KovoControlRole = Exclude<KovoBindSlot, '${PROBE_SLOT}'>
interface KovoBindSlots extends KovoBindParamKeys, Partial<Record<KovoBindSlot, KovoExchangeRef>> {
  control?: KovoExchangeRef
  /** Preparation write: binds \`victimSetup\` when it planted an owner canary, else stays unbound. */
  setup?: KovoExchangeRef
${KOVO_BIND_ARRAY_LINES}
  params?: KovoBindParams
}
`
