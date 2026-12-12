/**
 * `SDK_SURFACE_SPEC`: the ONE authoritative description of the `kovo.*` proof-script sandbox surface that
 * `openRoundSandbox` builds (`layer: verify`) — every `kovo.*` member, every `kovo.mint(kind)` with its exact options /
 * return shape, every settlement role tag, and the supporting request / response types. `renderKovoSdkDts` renders it
 * into the worker-readable `kovo.d.ts`; `tests/kovo-sdk-dts-contract.test.ts` pins its member / mint-kind sets to what
 * a real proof round exposes, so a runtime change that is not described here fails the contract.
 *
 * Documentation only: nothing here admits, routes, or settles anything (the host stays the sole validator and every
 * misuse still fails closed as `sandbox_api_misuse`).
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
  TARGET_LOAD_POLICY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import { ARRAY_SLOTS, CONFIGURE_PARAM_KINDS, SINGLE_SLOTS } from './prove-explicit-bindings.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import type { BooleanOperandFormat } from './prove-sandbox-api.ts'
import { KOVO_WS_USAGE } from './prove-ws-external.ts'

/** One `kovo.mint(kind)`: TypeScript of its `opts` / return value (rendered verbatim) and its doc line. */
export interface SdkMintSpec {
  readonly opts: string
  /** The host rejects the mint without `opts` (e.g. `fsSentinel` needs `webRoot`). */
  readonly optsRequired: boolean
  readonly returns: string
  readonly doc: string
}

/** One `kovo.<name>` member: its TypeScript member type (rendered verbatim) and doc lines. */
export interface SdkMemberSpec {
  readonly type: string
  readonly doc: readonly string[]
  /** Absent on some rounds (`kovo.state` without an explore scratch dir). */
  readonly optional: boolean
}

export interface KovoSdkSurfaceSpec {
  readonly mints: Readonly<Record<ProveMintKind, SdkMintSpec>>
  readonly members: Readonly<Record<string, SdkMemberSpec>>
  readonly exchangeRoles: Readonly<Record<string, string>>
  /** Supporting `Kovo*` request / response / browser / ws types the members reference. */
  readonly supportDeclarations: string
}

/** `"a" | "b"` string-literal union of `values` (deduplicated, in order); `never` when empty. */
export const unionOf = (values: Iterable<string>): string =>
  [...new Set(values)].map(v => JSON.stringify(v)).join(' | ') || 'never'

// Exhaustive `Record`s over the host's own format types: a new format fails tsc until it is rendered here.
const CANARY_FORMATS: Record<ProveCanaryFormat | 'default', 1> = {
  default: 1,
  slug: 1,
  email: 1,
  uuid: 1,
  httpsUrl: 1,
  url: 1,
}
const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, 1> = { numeric: 1, alphanumeric: 1 }
const CANARY_OPTS = `{ format?: ${unionOf(Object.keys(CANARY_FORMATS))} }`
const CANARY_FORMAT_DOC =
  '`format` lays the host secret out for strict fields: slug = 32 hex, email = `<32hex>@kovo-mint.invalid`, uuid = ' +
  'RFC 9562 v4, httpsUrl / url = `https://<32hex>.kovo-mint.invalid/cb` (formatted values are sent verbatim).'
const NO_OPTS = 'Record<string, never>'

const MINTS: Readonly<Record<ProveMintKind, SdkMintSpec>> = {
  victimCanary: {
    opts: CANARY_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Victim-owned canary planted by the victim persona; a probe response carrying it proves cross-tenant reach.\n' +
      CANARY_FORMAT_DOC,
  },
  mutationCanary: {
    opts: CANARY_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc: `Attacker-written value; a later readback carrying it proves the mutation landed.\n${CANARY_FORMAT_DOC}`,
  },
  mathChallenge: {
    opts: '{ openDelim?: string; closeDelim?: string; template?: string; mode?: KovoProveMode }',
    optsRequired: false,
    returns:
      '{ readonly id: string; readonly expr: KovoMintHandle; readonly benign: KovoMintHandle }',
    doc:
      'Arithmetic expression whose evaluated product appearing in the response proves server-side evaluation.\n' +
      '`template` (replaces the delimiters): the whole expression in the target syntax with exactly one `{a}` and ' +
      'one `{b}` slot; the host substitutes its own factors (default shape: `openDelim a*b closeDelim`).',
  },
  booleanPair: {
    opts:
      `{ baseValue: string; style?: ${unionOf(ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>)}; param?: string; ` +
      'sqlBreakout?: { closeParens?: string; castType?: string; commentTail?: string } }',
    optsRequired: true,
    returns:
      '{ readonly challengeId: string; readonly base: KovoMintHandle; readonly trueArm: KovoMintHandle; ' +
      'readonly falseArm: KovoMintHandle }',
    doc:
      'Boolean differential arms around the plain scalar `baseValue` the parameter normally carries; ' +
      '`sqlBreakout` asks the host to mint the arms inside a SQL cast/close-paren/comment frame.',
  },
  booleanOperands: {
    opts: `{ format?: ${unionOf(Object.keys(BOOLEAN_OPERAND_FORMATS))} }`,
    optsRequired: false,
    returns:
      '{ readonly challengeId: string; readonly a: KovoMintHandle; readonly bEqual: KovoMintHandle; ' +
      'readonly bUnequal: KovoMintHandle }',
    doc:
      'Open-ended operand triple for script-composed comparison arms (byte-parity checked by the host); ' +
      'satisfies the `booleanPair` premise of `query_differential`. Each arm carries TWO handles: ' +
      '`trueArm` = `ops.a` AND `ops.bEqual`; `falseArm` = `ops.a` AND `ops.bUnequal` (one handle per arm is ' +
      'rejected `missing_minted_operand_handle`).',
  },
  oobCanary: {
    opts: `{ carrier?: ${unionOf(['live', 'json', 'inert', 'imds', 'internal'])} }`,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Out-of-band callback: `live` (default) / `json` substitute to a broker callback URL, `inert` to a bare token, ' +
      '`imds` / `internal` to an internal sentinel URL (when the broker has an internal base).',
  },
  fsSentinel: {
    opts: '{ webRoot: string }',
    optsRequired: true,
    returns: '{ readonly path: string; readonly dir: string; readonly nonce: string }',
    doc:
      'Host-planted secret file (`path`) + write-drop dir (`dir`) outside the served root `webRoot`; the secret never ' +
      'leaves the host.\nTake `kovo.mint("fsSnapshot")` before and after each write arm.',
  },
  fsSnapshot: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: '{ readonly seq: number; readonly entries: number }',
    doc: 'Attested snapshot of the latest fsSentinel drop directory (mint fsSentinel first).',
  },
  corsCanaryOrigin: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc: 'Unregistered canary origin to send as `Origin` on a credentialed read.',
  },
  redirectCanary: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc: 'Canary absolute URL an open redirect must send the client to (3xx `Location`).',
  },
  archiveEntryCanary: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'string',
    doc:
      "Host-minted hex canary the uploader embeds in a stored file / entry name; a distinct downloader's ZIP " +
      'entry carrying it that escapes the archive root (`../`) proves archive entry traversal.',
  },
  timingDose: {
    opts: '{ unitSeconds: number; mechanism?: KovoTimingMechanism }',
    optsRequired: true,
    returns: 'KovoMintHandle',
    doc: 'Dose-0 delay literal sent in ONE request; the host replays it over a randomized 0 / u / 2u schedule.',
  },
  browserExecNonce: {
    opts: NO_OPTS,
    optsRequired: false,
    returns: 'KovoMintHandle',
    doc:
      'Host-tracked `browser_exec` sink nonce: plant the handle in the payload (kovo.http), then arm a ' +
      "`kovo.browser.visit` / `session` with `{ attestationNonce: handle, role: 'probe' }` plus a same-page " +
      "`role: 'control'` clean-twin visit armed with the same handle.",
  },
}

/** Role tags the host settlements read off `kovo.http(..., { role })` (any other tag is recorded verbatim). */
const EXCHANGE_ROLES: Readonly<Record<string, string>> = {
  probe: 'The attack request the oracle judges.',
  control: 'Paired twin of the probe the target must deny or answer benignly.',
  baseline: 'Reference response of the unmodified request (shape the probe is compared against).',
  variant: 'Modified request whose response must differ from baseline in the oracle-specific way.',
  benignControl: 'Benign twin of the variant on the same surface (difference is payload-caused).',
  setup: 'State preparation; never judged as the attack request.',
  upload:
    'Uploader persona storing the archiveEntryCanary-bearing name a distinct downloader zips.',
  victimSetup: 'Victim persona creating the object that carries the victim canary.',
  beforeRead: 'State readback before the transition / probe.',
  afterRead: 'State readback after the probe (shows the effect).',
  readback: 'Readback of state written by a transition arm.',
  transition: 'State-machine transition arm.',
  cleanup: 'Teardown; never judged as the attack request.',
  attackerBaseline: "Attacker persona's own-tenant baseline read.",
  privilegedControl: 'Outranking same-tenant persona performing the action legitimately.',
  unauthControl: 'Credential-free control of the same action.',
  anon: 'Anonymous control (host-assigned for anonymous denied controls).',
  trueArm: 'Boolean differential true arm.',
  falseArm: 'Boolean differential false arm.',
  freshState: 'Race twin seeded with a fresh mutationCanary.',
  parallel: 'Concurrent burst member of a race.',
  serial: 'Serialized twin of a race burst.',
  twinRead: 'Readback of the authority twin (mass assignment).',
  capabilityDenied: 'Capability premise: the persona is denied the privileged field / action.',
  capabilityGranted: 'Capability premise: a granted persona may perform it.',
  wrongFactor: 'Step-up control carrying a wrong second factor.',
  invalidGuess: 'One distinct invalid credential guess of an anti-abuse burst (fixed login id).',
  validControl: 'The valid credential sent right after the anti-abuse burst, at its cadence.',
  superiorControl:
    'Self role grant: an outranking persona served the gate G (the object the grant reaches).',
  deniedBefore: 'Self role grant: principal_a strictly denied (401/403) on G before its own write.',
  aliveBefore:
    "Self role grant: principal_a's self-identity read before the write (args.selfIdentityPath).",
  grantedAfter: 'Self role grant: principal_a served G after the write.',
  aliveAfter: "Self role grant: principal_a's self-identity read after the write.",
  sessionBridge: 'Self role grant: a credential refresh hop between the write and grantedAfter.',
  twinControl: "Self role grant: twin P' sends the write's skeleton without the restricted field.",
  twinDeniedBefore: "Self role grant: twin P' strictly denied on G before its field-only write.",
  twinProbe: "Self role grant: twin P' replays the write carrying only the restricted field.",
  twinGrantedAfter: "Self role grant: twin P' served G after its field-only write.",
}

const member = (type: string, ...doc: string[]): SdkMemberSpec => ({ type, doc, optional: false })

/** `kovo.ws` doc: the runtime's own call signature (`KOVO_WS_USAGE`) plus a worked graphql-ws recipe. */
const KOVO_WS_RECIPE: readonly string[] = [
  `Signature: ${KOVO_WS_USAGE}.`,
  "Recipe: `const out = await kovo.ws(a.id, { url: '/graphql', protocol: 'graphql-transport-ws', initMessage: " +
    "{ type: 'connection_init' }, subscribeMessage: { id: '1', type: 'subscribe', payload: { query } }, " +
    "untilFirstNext: true, role: 'probe' })`",
  'then read `out.connected`, `out.graphqlWs?.nextCount` and `out.frames` (plain sockets: `messages: [...]`).',
  'Connect params ride `query: { k: v }` (appended to the same-origin upgrade URL); a `{ binaryBase64 }` message is ' +
    "one binary frame, and binary `out.frames` (`opcode: 'binary'`) carry base64 `data`.",
]

/** Every `kovo.*` member a proof / explore round exposes (pinned to the runtime by the contract test). */
const MEMBERS: Readonly<Record<string, SdkMemberSpec>> = {
  round: member('0 | 1 | 2', '0 = explore round, 1 / 2 = proof rounds.'),
  args: member(
    'Readonly<Record<string, unknown>>',
    '`--prove` script args (e.g. statePath, tamperKind, effect, handler, mintedUrl).',
  ),
  origin: member('string', 'Target origin; relative urls resolve against it.'),
  origins: member('readonly string[]', 'Every origin the broker may reach.'),
  personas: member(
    'readonly KovoPersona[]',
    'Run personas (`id` is what every `persona` argument takes), then the unauthenticated `anonymous` entry LAST',
    '(`authenticated: false`); pair RBAC roles by `rank` (declared role rank), never by array order.',
    '`label` carries operator notes (e.g. disposable account); the same list is `/kovo-shared/personas.json`.',
  ),
  http: member('KovoHttp', 'Brokered HTTP (the only way to reach the target).'),
  get: member('KovoVerb', '`kovo.http` with method GET.'),
  post: member('KovoVerb', '`kovo.http` with method POST.'),
  put: member('KovoVerb', '`kovo.http` with method PUT.'),
  patch: member('KovoVerb', '`kovo.http` with method PATCH.'),
  delete: member('KovoVerb', '`kovo.http` with method DELETE.'),
  burst: member(
    'KovoBurst',
    'Host-synchronized race burst: every arm is prepared and its origin quiesce-leased, then all are sent at once.',
    "Race twin: `await kovo.burst(spec, N)` (role: 'parallel'); 2-op race: `kovo.burst([opA, opB])`.",
  ),
  fetchPageBundles: member(
    '(persona: KovoPersonaId, pagePath: string, opts?: { match?: string | RegExp; maxBundles?: number; ' +
      'contextChars?: number }) => Promise<KovoFetchPageBundlesResult>',
    'Live page + same-origin script assets fetched via `kovo.get`, searched for `match`.',
  ),
  mint: member(
    'KovoMint',
    'Host-minted premise material, one overload per kind (see `KovoMintCatalog`).',
    'Unknown kinds or options fail closed as `sandbox_api_misuse`.',
  ),
  ws: member('KovoWs', 'Host-brokered WebSocket conversation.', ...KOVO_WS_RECIPE),
  defer: member(
    '(fn: () => unknown | Promise<unknown>) => void',
    'Cleanup run after the script ends (even on timeout / error).',
  ),
  note: member(
    '(label: string, detail?: unknown) => void',
    'Diagnostic note surfaced in the verdict hint.',
  ),
  bind: member(
    '(slots: KovoBindSlots) => void',
    'Bind recorded exchanges (exchangeId or response) to kernel slots explicitly.',
  ),
  adopt: member(
    '(exchangeIdOrResponse: KovoExchangeRef, pointer: string, options?: ' +
      "{ from?: 'body' | 'location' } | { from: 'text'; until: string }) => string",
    'A scalar from a recorded authenticated 2xx response: RFC 6901 pointer or dotted path.',
    "`from: 'location'` reads a 201 / 302 / 303 created-object Location ('/location/path/<i>', " +
      "'/location/query/<name>'); the JSON body (default on a 2xx) is never shadowed by it. HTML / text bodies: " +
      "`kovo.adopt(res, '<p class=\"id\">', { from: 'text', until: '</p>' })` returns the trimmed text between the ONE " +
      'occurrence of the pointer text and the next `until`.',
  ),
  browser: member(
    'KovoBrowser',
    'Rendered browser over the broker; rejects with `browser_unavailable` when the run has none.',
  ),
  matrix: member(
    '<P, V, R>(personas: readonly P[], values: readonly V[], fn: (persona: P, value: V) => R | Promise<R>) => ' +
      'Promise<Array<KovoMatrixCell<P, V, Awaited<R>>>>',
    'fn(persona, value) for every combination, started at once; one settled cell each (never rejects per cell).',
  ),
  storedCompute: member(
    '<C>(opts: KovoStoredComputeOptions<C>) => Promise<KovoStoredComputeResult>',
    '`compute_expr` stored mode in kernel order (submit with `--mode stored`): mints two host math challenges, then',
    'baseline render (`baselineRead()`, else `read(undefined)`) > `store(benign)` + `read` > `store(exprA)` + `read`',
    '> `store(exprB)` + `read`. `read(created)` gets what `store` returned (id-allocating routes work); every `read` /',
    "`baselineRead` request is tagged `role: 'afterRead'`. `read` must await exactly one request (or one",
    '`kovo.settle` series over a deferred write: every read is recorded and tagged).',
  ),
  settle: member(
    '<R>(read: () => R | Promise<R>, opts?: { windowMs?: number }) => Promise<KovoSettleResult<Awaited<R>>>',
    'Sleep-free convergence poll: the host re-runs `read` (each run awaits >= 1 `kovo.http`) every registered',
    `interval (${PROVE_SETTLE_POLL_INTERVAL_MS}ms) until two consecutive reads' last responses match (status + ` +
      `normalized body), the window (default ${OOB_CUSTODY_GRACE_DEFAULT_MS}ms, max ${OOB_CUSTODY_GRACE_MAX_MS}ms, ` +
      'clamped to the round clock) ends, or the round halts. Returns EVERY read in order.',
  ),
  oob: member(
    'KovoOob',
    "Read-only snapshot of out-of-band callbacks already received for this round's `oobCanary` mints.",
  ),
  state: {
    type: 'KovoState',
    doc: ['Absent in explore rounds without a scratch dir.'],
    optional: true,
  },
}

const BIND_PARAM_TYPES = {
  path: 'string | readonly string[]',
  string: 'string',
  object: 'Record<string, unknown>',
} as const
/** `kovo.bind` slot / param declarations rendered from the binder's own key tables (one source of truth). */
const KOVO_BIND_SLOT_LINES = [...SINGLE_SLOTS].map(k => `  ${k}?: KovoExchangeRef`).join('\n')
const KOVO_BIND_ARRAY_LINES = [...ARRAY_SLOTS.keys()]
  .map(k => `  ${k}?: readonly KovoExchangeRef[]`)
  .join('\n')
const KOVO_BIND_PARAM_LINES = [...CONFIGURE_PARAM_KINDS]
  .map(([k, kind]) => `  ${k}?: ${BIND_PARAM_TYPES[kind]}`)
  .join('\n')

/** `kovo.burst` arm ceiling: the broker's registered per-origin in-flight hard ceiling (see `prove-burst.ts`). */
const BURST_ARM_CEILING = TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight

const SUPPORT_DECLARATIONS = `
/** Opaque \`__KOVO_MINT_<hex>__\` handle (formatted canaries: the value itself); the host substitutes on the wire. */
type KovoMintHandle = string
interface KovoHttpOptions {
  method?: string; headers?: Record<string, string>
  query?: Record<string, string | number | boolean> | URLSearchParams
  cookies?: Record<string, string | number | boolean>
  /** Exactly one body carrier: body | json | form | bodyBase64 | multipart. */
  body?: string; json?: unknown
  form?: Record<string, string | number | boolean> | URLSearchParams
  bodyBase64?: string
  multipart?: ReadonlyArray<{ name: string; value?: string; base64?: string; filename?: string; contentType?: string }>
  /** Do not send the target Origin header. */
  skipOrigin?: boolean
  /**
   * Host anti-forgery binding. Default \`'auto'\`: on a mutation the host binds the persona jar's CSRF token (header
   * and/or form / JSON / multipart field) plus same-origin Origin / Referer, so a script that writes no token may still
   * send a valid one (trace \`host:[...]\` lists the header names the host added). \`'omit'\`: the request goes out
   * exactly as written; every csrf_bypass \`role:'probe'\` needs it (a host-bound probe settles as carrying a valid
   * token). Never call account-deletion or other destructive self-service endpoints on seeded personas.
   */
  csrf?: 'auto' | 'omit'
  /** Settlement role tag of this exchange (custom tags are recorded verbatim). */
  role?: KovoExchangeRole | (string & {})
  /** Explore-only redirect following (the host decides whether it is allowed). */
  followRedirects?: boolean
}

/** \`path\` is an alias of \`url\` (pass one). */
type KovoHttpRequest = KovoHttpOptions & ({ url: string } | { path: string })
/** Response header record + non-enumerable fetch-style reads (\`entries\` / \`keys\` / \`values\` return arrays). */
type KovoResponseHeaders = Readonly<Record<string, string>> & {
  get(name: string): string | null; has(name: string): boolean
  forEach(cb: (value: string, name: string) => void): void
  entries(): [string, string][]; keys(): string[]; values(): string[]
}
/** Frozen, scrubbed response view. */
interface KovoResponse {
  readonly status: number
  readonly ok: boolean
  /** Lowercase keys (\`headers['content-type']\`); fetch-style \`get\` / \`has\` are case-insensitive. */
  readonly headers: KovoResponseHeaders
  /** Raw body string (empty on 204 / HEAD). */
  readonly body: string
  /** PROPERTY alias of \`body\` (read \`res.text\`, never call \`res.text()\`). */
  readonly text: string
  /** The broker cut the body at its response-size cap. */
  readonly bodyTruncated: boolean
  /** Pass to \`kovo.bind\` / \`kovo.adopt\`. */
  readonly exchangeId: string
  readonly location: string | null; readonly cookies: Readonly<Record<string, string>>
  header(name: string): string | undefined
  /** METHOD: structured decode (JSON, XML, RSC Flight); \`undefined\` when not structured. */
  json(): unknown
  match(re: RegExp | string, group?: number): string | null
  input(name: string | RegExp): string | null; meta(name: string): string | null
}

/** Pass the url once: \`(persona, url | 'METHOD /path', opts?)\`, \`(persona, req)\` or \`({ persona, url, ... })\`. */
interface KovoHttp {
  (persona: KovoPersonaId, url: string, opts?: KovoHttpOptions): Promise<KovoResponse>
  (persona: KovoPersonaId, req: KovoHttpRequest): Promise<KovoResponse>
  (req: KovoHttpRequest & { persona: KovoPersonaId }): Promise<KovoResponse>
}

/** One \`kovo.burst\` arm: a \`kovo.http({ persona, url, ... })\` request object (no redirect following). */
type KovoBurstSpec = Omit<KovoHttpOptions, 'followRedirects'> & ({ url: string } | { path: string }) & {
  persona: KovoPersonaId
}
/** Distinct arms (\`specs[]\`) or \`count\` clones; 2..${BURST_ARM_CEILING} arms; responses in index order. */
interface KovoBurst {
  (specs: readonly KovoBurstSpec[]): Promise<KovoResponse[]>
  (spec: KovoBurstSpec, count: number): Promise<KovoResponse[]>
}

/** At most 3 arguments: role / json / headers go in the options object. */
type KovoVerb = (persona: KovoPersonaId, url: string, opts?: Omit<KovoHttpOptions, 'method'>) => Promise<KovoResponse>

/** A persona handle (\`kovo.personas[i].id\`) or \`'anonymous'\`; it is ALWAYS the 1st argument, before the url. */
type KovoPersonaId = string
interface KovoPersona {
  readonly id: string; readonly tenant: string | null; readonly role: string | null; readonly authenticated: boolean
  /** Host-declared role rank (higher outranks); \`null\` when undeclared and for \`anonymous\`. */
  readonly rank: number | null
  /** Operator role label / notes (host-redacted, informational, never a rank); \`null\` when undeclared. */
  readonly label: string | null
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
  visit(persona: KovoPersonaId, url: string, opts?: KovoBrowserVisitOptions): Promise<KovoBrowserVisitResult>
  session(
    persona: KovoPersonaId,
    url: string,
    steps: readonly KovoBrowserStep[],
    opts?: KovoBrowserVisitOptions,
  ): Promise<KovoBrowserVisitResult>
}

/** Exactly \`{ binaryBase64 }\` = one binary (opcode 0x2) frame of the decoded bytes; any other value is a text frame. */
type KovoWsMessage = unknown | { binaryBase64: string }

interface KovoWsRequest {
  url: string; protocol?: string; headers?: Record<string, string>
  /** Connect query params, URL-encoded onto the same-origin upgrade URL (mint handles resolved). */
  query?: Record<string, string>
  initMessage?: KovoWsMessage; subscribeMessage?: KovoWsMessage; messages?: KovoWsMessage[]
  role?: KovoExchangeRole | (string & {})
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
}

interface KovoWs {
  (persona: KovoPersonaId, urlOrReq: string | KovoWsRequest): Promise<KovoWsOutcome>
  (req: KovoWsRequest & { persona?: KovoPersonaId }): Promise<KovoWsOutcome>
}

type KovoMatrixCell<P, V, R> =
  | { readonly persona: P; readonly value: V; readonly ok: true; readonly result: R }
  | { readonly persona: P; readonly value: V; readonly ok: false; readonly error: { name: string; message: string } }

/** Explore: persistent across explore rounds; --prove: a round-local view of the frozen explore snapshot. */
interface KovoState {
  get(key: string): unknown; set(key: string, value: unknown): void; del(key: string): boolean
  keys(): string[]; all(): Record<string, unknown>
}

/** \`kovo.storedCompute\` callbacks: \`store\` sends the host handle \`value\` and returns what \`read\` needs. */
interface KovoStoredComputeOptions<C> {
  store: (value: KovoMintHandle) => C | Promise<C>
  read: (created: C | undefined) => unknown
  /** Baseline render before any store (id-allocating routes: read an existing object). */
  baselineRead?: () => unknown
  openDelim?: string; closeDelim?: string; mode?: KovoProveMode
}

/** Each render callback's own return value, in kernel order. */
interface KovoStoredComputeResult {
  readonly baseline: unknown; readonly control: unknown; readonly challengeA: unknown; readonly challengeB: unknown
}

/** \`kovo.settle\`: why the poll stopped, its clamped budget, and every read (callback value) in issue order. */
interface KovoSettleResult<R> {
  readonly outcome: 'converged' | 'budget_exhausted' | 'aborted'
  readonly budgetMs: number
  readonly reads: ReadonlyArray<{ readonly atMs: number; readonly digest: string; readonly value: R }>
}

/** Out-of-band receipts keyed by mint handle (never the raw token); \`[]\` when the round has no live canary. */
interface KovoOob {
  received(handle?: KovoMintHandle): Promise<ReadonlyArray<{
    readonly handle: KovoMintHandle; readonly carrier: 'live' | 'json' | 'inert' | 'imds' | 'internal'
    readonly protocol: string; readonly receivedAtMs: number
  }>>
}

/** An exchangeId or a \`kovo.http\` response of this round. */
type KovoExchangeRef = string | KovoResponse

/** Settlement params (\`params\` or the same keys top-level); path params take a pointer, dotted path or segments. */
interface KovoBindParams {
${KOVO_BIND_PARAM_LINES}
  [key: string]: unknown
}

interface KovoBindSlots {
${KOVO_BIND_SLOT_LINES}
  control?: KovoExchangeRef
${KOVO_BIND_ARRAY_LINES}
  /** RFC 6901 pointer of the secondary-FK leaf. */
  fkLeafPath?: string | readonly string[]
  /** \`'relPath:line'\` of the white-box guard. */
  guardAnchor?: string
  guardScope?: 'target' | 'sibling'
  params?: KovoBindParams
  /** Top-level spelling of the known \`params\` keys. */
${KOVO_BIND_PARAM_LINES}
}
`

/** The authoritative `kovo.*` proof-script surface (rendered by `renderKovoSdkDts`). */
export const SDK_SURFACE_SPEC: KovoSdkSurfaceSpec = {
  mints: MINTS,
  members: MEMBERS,
  exchangeRoles: EXCHANGE_ROLES,
  supportDeclarations: SUPPORT_DECLARATIONS,
}
