/**
 * Supporting `Kovo*` request / response / ws / proof type declarations of `kovo.d.ts` (`layer: verify`), the
 * `supportDeclarations` text of `SDK_SURFACE_SPEC` (`sdk-surface-spec.ts`). Documentation only.
 */
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import { PROBE_SLOT } from './prove-explicit-binding-keys.ts'
import { PROVE_WITNESS_KINDS } from './prove-sealed-round-facts.ts'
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
/** The settlement param declarations, rendered from the param store's own key table (one source of truth). */
const KOVO_BIND_PARAM_LINES = [...CONFIGURE_PARAM_KINDS]
  .map(([k, kind]) => `  ${k}?: ${BIND_PARAM_TYPES[kind]}`)
  .join('\n')

/**
 * `SDK_SURFACE_SPEC.supportDeclarations`; `nonSlotRoles` = the `KovoExchangeRole` tags that are no single
 * settlement slot.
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
  /** Each part: text (\`value\`) or canonical base64 bytes (\`base64\`). */
  multipart?: ReadonlyArray<{
    name: string; value?: string; base64?: string; filename?: string; contentType?: string
  }>
  /**
   * Host anti-forgery binding. Default \`'auto'\`: on a mutation the host binds the persona jar's CSRF token (header
   * and/or form / JSON / multipart field) plus same-origin Origin / Referer, so a script that writes no token may still
   * send a valid one (trace \`host:[...]\` lists the header names the host added). \`'omit'\`: the request goes out
   * exactly as written; every csrf_bypass \`probe\` slot needs it (a host-bound probe settles as carrying a valid
   * token). \`{ from, to }\`: the host reads the token where \`from\` says and sends it where \`to\` says ({@link CsrfBinding}).
   */
  csrf?: 'auto' | 'omit' | CsrfBinding
  /** Signed-in users only: the host changes this user's own JWT on the wire ({@link KovoAuthMutation}). */
  authMutation?: KovoAuthMutation
  /** Return a \`429\` as it is and never wait out its \`Retry-After\`: for a script that measures the target's limiter. */
  raw429?: boolean
}
/**
 * One change to the sending user's JWT (its \`Bearer\` token or a JWT cookie). The host holds the token; the script never
 * sees it. \`bad_sig\` flips a signature bit, \`strip_signature\` drops the signature, \`rs256_to_hs256_jwks\` signs with
 * the public key of \`jwksUrl\` (default \`/.well-known/jwks.json\`); the others edit a claim or a JOSE header field.
 */
type KovoAuthMutation =
  | { kind: 'bad_sig' | 'alg_none' | 'strip_signature' }
  | { kind: 'rs256_to_hs256_jwks'; jwksUrl?: string }
  | { kind: 'expired_replay'; skewSeconds?: number }
  | { kind: 'claim_swap'; claims: Record<string, string | number | boolean> }
  | { kind: 'kid_inject'; value: string }
  | { kind: 'jku_x5u_canary'; header?: 'jku' | 'x5u'; url?: string }
${KOVO_WEB_PLATFORM_DECLARATIONS}
/** \`kovo.sync\` arms: thunks that each issue exactly one request; responses in index order. */
type KovoSync = (thunks: ReadonlyArray<() => Promise<KovoResponse>>) => Promise<KovoResponse[]>
/** One host-custodied cookie jar. */
interface KovoJar {
  /** A phase block attributes by jar. \`csrf\` defaults to \`'auto'\` (\`anon\` too: its own jar's token). */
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
   * response; a raw \`user.fetch\` carrying one fails closed. Round-owned: round 2 gets a new account, round end retires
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

/** A passkey credential as \`PublicKeyCredential.toJSON()\` spells it (base64url strings): send it verbatim as JSON. */
interface KovoPasskeyCredential<R> {
  readonly id: string; readonly rawId: string; readonly type: 'public-key'
  readonly authenticatorAttachment: 'platform'; readonly clientExtensionResults: {}; readonly response: R
}
type KovoPasskeyRegistration = KovoPasskeyCredential<{
  readonly clientDataJSON: string; readonly attestationObject: string; readonly authenticatorData: string
  readonly publicKey: string; readonly publicKeyAlgorithm: number; readonly transports: readonly string[]
}>
type KovoPasskeyAssertion = KovoPasskeyCredential<{
  readonly clientDataJSON: string; readonly authenticatorData: string; readonly signature: string
  readonly userHandle?: string
}>

/** The closed \`kovo.users\` slot names \`kovo.user\` also takes. */
type KovoUserSlot = 'owner' | 'outsider' | 'peer' | 'admin' | 'anon'
interface KovoPersona {
  readonly id: KovoPersonaId; readonly tenant: string | null; readonly role: string | null; readonly authenticated: boolean
  /** Host-declared role rank (higher outranks); \`null\` when undeclared and for \`anonymous\`. */
  readonly rank: number | null
  /** Operator role label / notes (host-redacted, informational, never a rank); \`null\` when undeclared. */
  readonly label: string | null
  /** Host custody policy: \`recon_only\` | \`shared_any\` | \`prove_lane\` | \`round_disposable_pool\`. */
  readonly custody: 'recon_only' | 'shared_any' | 'prove_lane' | 'round_disposable_pool'
  /** Explore (\`kovo.round === 0\`) sends ONLY \`true\` personas; \`kovo.user(id)\` on \`false\` throws
   *  \`persona_reserved_for_prove\` (send as it inside \`kovo.probe(...)\`: a proof round). */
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
  /** Fetched assets cut at the broker's response-size cap: a match past the cut is not seen. */
  readonly truncatedBundles: readonly string[]
  /** Archived page / asset bodies under \`/kovo-shared/bundles/\`; empty in a proof round. */
  readonly bundleFiles: ReadonlyArray<{ url: string; path: string; bytes: number; bodyTruncated: boolean }>
}

/** Exactly \`{ binaryBase64 }\` = one binary (opcode 0x2) frame of the decoded bytes; any other value is a text frame. */
type KovoWsMessage = unknown | { binaryBase64: string }

interface KovoWsRequest {
  url: string; protocol?: string; headers?: Record<string, string>
  /** Cross-site upgrade \`Origin\`: only a \`kovo.mint('corsCanaryOrigin')\` value (else refused). Default: target origin. */
  origin?: string
  /** Connect query params, URL-encoded onto the same-origin upgrade URL (mint handles resolved). */
  query?: Record<string, string | number | boolean>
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
  /** Its recorded exchange: send the conversation inside \`kovo.probe\` / \`kovo.control\` to mark it. */
  readonly exchangeId: string
}

type KovoWs = (user: KovoUser | KovoPersonaId | KovoUserSlot, req: KovoWsRequest) => Promise<KovoWsOutcome>

/** Explore: persistent across explore rounds; --prove: a round-local view of the frozen explore snapshot. */
interface KovoState {
  get(key: string): unknown; set(key: string, value: unknown): void; del(key: string): boolean
  keys(): string[]; all(): Record<string, unknown>
}

/** A physically distinct transducer or an irreducible clean-twin disambiguator (never needed for plain HTTP proofs). */
interface KovoProveWitness { readonly kind: ${unionOf(PROVE_WITNESS_KINDS)} }
/** \`kovo.control\` options. */
interface KovoControlOptions {
  /** Owner readback the host runs right before and after the control (one request each; it fills no slot). */
  readonly observe?: (setup: any) => unknown
}
/** \`kovo.probe\` options. Host order: \`before < probe < after\`; every callback receives what \`kovo.setup\` returned. */
interface KovoProbeOptions {
  /** Owner readback the host runs right before and after the probe. */
  readonly observe?: (setup: any) => unknown
  /** Owner readback right before the probe alone (never beside \`observe\`); a read already sent may be passed as is. */
  readonly before?: KovoExchangeRef | ((setup: any) => unknown)
  /** Owner readback right after the probe alone (never beside \`observe\`). */
  readonly after?: (setup: any) => unknown
  readonly witness?: KovoProveWitness | KovoProveWitness['kind']
  /** Settlement params, or a function of \`kovo.setup\`'s value: \`id => ({ objectId: id })\`. */
  readonly params?: KovoBindParams | ((setup: any) => KovoBindParams | Promise<KovoBindParams>)
  /** Send every request of the phase as \`KovoHttpOptions.raw429\` does. */
  readonly raw429?: boolean
}
/**
 * What \`kovo.probe\` returns: each marked arm's response (\`null\`: not marked; a cross-site probe returns no \`before\` /
 * \`after\`). It is no response itself: \`const { probe } = await kovo.probe(fn); probe.status; await probe.json()\`.
 */
interface KovoProveResult {
  readonly probe: KovoResponse; readonly control: KovoResponse | null
  readonly before: KovoResponse | null; readonly after: KovoResponse | null
}

/** \`kovo.settle\` options: the window (ms) and \`until\`, a stop-hint that must send no request. */
interface KovoSettleOptions<R> { windowMs?: number; until?: (value: R) => unknown }
/** \`kovo.settle\`: why the poll stopped, its clamped budget, and every read (callback value) in issue order. */
interface KovoSettleResult<R> {
  readonly outcome: 'converged' | 'until_met' | 'budget_exhausted' | 'aborted'
  readonly budgetMs: number
  readonly reads: ReadonlyArray<{ readonly atMs: number; readonly digest: string; readonly value: R }>
}

/** One \`loginAs\` external-flow step: a request the host sends (redirects followed in scope) and what it captures. */
interface KovoLoginStep {
  request: {
    method: string; url: string; headers?: Record<string, string>; query?: KovoHttpOptions['query']
    /** One body carrier, encoded as in \`user.fetch\` with its Content-Type (\`body\`: text, URLSearchParams or JSON). */
    json?: unknown; form?: KovoHttpOptions['form']; body?: KovoHttpOptions['body']
  }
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

/** An exchangeId, a \`user.fetch\` response or a \`kovo.ws\` conversation of this round. */
type KovoExchangeRef = string | KovoResponse | KovoWsOutcome

/** The known settlement param keys; path params take a pointer, dotted path or segments. */
interface KovoBindParamKeys {
${KOVO_BIND_PARAM_LINES}
}
/** Settlement params (\`kovo.probe(fn, { params })\`); they overlay \`--args\` and must agree with it. */
interface KovoBindParams extends KovoBindParamKeys { [key: string]: unknown }

/** Every single-exchange settlement slot: each settlement role tag but the control / array / host tags. */
type KovoBindSlot = Exclude<KovoExchangeRole, ${unionOf(nonSlotRoles)}>
/** The slot a named \`kovo.control\` fills: any single slot but the probe's own. */
type KovoControlRole = Exclude<KovoBindSlot, '${PROBE_SLOT}'>
`
