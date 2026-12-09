/**
 * The proof-script SDK declaration file (`kovo.d.ts`) a worker reads from the run-shared plane
 * (`/kovo-shared/kovo-sdk/kovo.d.ts`, `layer: verify`): the `kovo.*` sandbox API `openRoundSandbox` builds, with the
 * oracle / dialect / mode unions joined from the ONE oracle manifest (`describeOracles()` over the schema-validated
 * `prove-dialects.data.json`) and the mint-kind table checked exhaustively against `ProveMintKind` at compile time.
 *
 * Documentation only: nothing here admits, routes, or settles anything (the host stays the sole validator and every
 * misuse still fails closed as `sandbox_api_misuse`). Workers open it on demand with `cat` / `rg`, so the prompt never
 * carries it.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import { describeOracles, type ProveOracleDescriptor } from './prove-oracle-routing.ts'
import type { ProveMintKind } from './prove-round-state.ts'
import type { BooleanOperandFormat } from './prove-sandbox-api.ts'

/** One mint kind: the TypeScript types of its `opts` / return value (rendered verbatim) and its doc line. */
type MintKindDoc = { readonly opts: string; readonly returns: string; readonly doc: string }

/** `"a" | "b"` string-literal union of `values` (deduplicated, in order); `never` when empty. */
const unionOf = (values: Iterable<string>): string =>
  [...new Set(values)].map(v => JSON.stringify(v)).join(' | ') || 'never'

// Exhaustive `Record`s over the host's own format types: a new format fails tsc until it is rendered here.
const CANARY_FORMATS: Record<ProveCanaryFormat | 'default', 1> = {
  default: 1,
  slug: 1,
  email: 1,
  uuid: 1,
}
const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, 1> = { numeric: 1, alphanumeric: 1 }
const OOB_CARRIERS = unionOf(['live', 'json', 'inert'])

/** Every `kovo.mint(kind)` the host admits (`Record<ProveMintKind, ...>`: a new kind fails tsc until it is documented). */
function mintKindDocs(timingMechanisms: string): Readonly<Record<ProveMintKind, MintKindDoc>> {
  const booleanStyles = unionOf(ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>)
  return {
    victimCanary: {
      opts: `{ format?: ${unionOf(Object.keys(CANARY_FORMATS))} }`,
      returns: 'KovoMintHandle',
      doc: 'Victim-owned canary planted by the victim persona; a probe response carrying it proves cross-tenant reach.',
    },
    mutationCanary: {
      opts: 'Record<string, never>',
      returns: 'KovoMintHandle',
      doc: 'Attacker-written value; a later readback carrying it proves the mutation landed.',
    },
    mathChallenge: {
      opts: '{ openDelim?: string; closeDelim?: string; mode?: KovoProveMode }',
      returns: 'Readonly<{ id: string; expr: KovoMintHandle; benign: KovoMintHandle }>',
      doc: 'Arithmetic expression whose evaluated product appearing in the response proves server-side evaluation.',
    },
    booleanPair: {
      opts: `{ baseValue: string; style?: ${booleanStyles}; param?: string }`,
      returns:
        '{ readonly challengeId: string; readonly base: KovoMintHandle; readonly trueArm: KovoMintHandle; ' +
        'readonly falseArm: KovoMintHandle }',
      doc: 'Boolean differential arms around the plain scalar `baseValue` the parameter normally carries.',
    },
    booleanOperands: {
      opts: `{ format?: ${unionOf(Object.keys(BOOLEAN_OPERAND_FORMATS))} }`,
      returns:
        '{ readonly challengeId: string; readonly a: KovoMintHandle; readonly bEqual: KovoMintHandle; ' +
        'readonly bUnequal: KovoMintHandle }',
      doc: 'Open-ended operand triple for script-composed comparison arms (byte-parity checked by the host).',
    },
    oobCanary: {
      opts: `{ carrier?: ${OOB_CARRIERS} }`,
      returns: 'KovoMintHandle',
      doc: 'Out-of-band callback: `live` (default) / `json` substitute to a broker callback URL, `inert` to a bare token.',
    },
    fsSentinel: {
      opts: '{ webRoot: string }',
      returns: '{ readonly path: string; readonly dir: string; readonly nonce: string }',
      doc: 'Host-planted secret file (`path`) + write-drop dir (`dir`) outside the served root; the secret never leaves the host.',
    },
    fsSnapshot: {
      opts: 'Record<string, never>',
      returns: '{ readonly seq: number; readonly entries: number }',
      doc: 'Attested snapshot of the fsSentinel drop directory (take one before and after each write arm).',
    },
    corsCanaryOrigin: {
      opts: 'Record<string, never>',
      returns: 'string',
      doc: 'Unregistered canary origin to send as `Origin` on a credentialed read.',
    },
    redirectCanary: {
      opts: 'Record<string, never>',
      returns: 'string',
      doc: 'Canary absolute URL an open redirect must send the client to (3xx `Location`).',
    },
    timingDose: {
      opts: `{ unitSeconds: number; mechanism?: ${timingMechanisms} }`,
      returns: 'KovoMintHandle',
      doc: 'Dose-0 delay literal sent in ONE request; the host replays it over a randomized 0 / u / 2u schedule.',
    },
  }
}

/** Role tags the host settlements read off `kovo.http(..., { role })` (any other tag is recorded verbatim). */
const EXCHANGE_ROLE_DOCS: Readonly<Record<string, string>> = {
  probe: 'The attack request the oracle judges.',
  control: 'Paired twin of the probe the target must deny or answer benignly.',
  baseline: 'Reference response of the unmodified request (shape the probe is compared against).',
  variant: 'Modified request whose response must differ from baseline in the oracle-specific way.',
  benignControl: 'Benign twin of the variant on the same surface (difference is payload-caused).',
  setup: 'State preparation; never judged as the attack request.',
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
}

const docComment = (lines: readonly string[], indent = ''): string =>
  [
    `${indent}/**`,
    ...lines
      .flatMap(l => l.split('\n'))
      .map(l => `${indent} * ${l.replaceAll('*/', '*\\/')}`.trimEnd()),
    `${indent} */`,
  ].join('\n')

function oracleMember(r: ProveOracleDescriptor): string {
  const dialects = r.dialects.map(
    d =>
      `- \`${d.id}\`: mode \`${d.mode}\`, mints [${d.mintKinds.join(', ')}]` +
      (d.requiresAnonControl ? ', requires an anonymous denied control' : ''),
  )
  return [
    docComment(
      [
        `Settlement \`${r.settlement}\` (${r.readOnly ? 'read lease' : 'write lease'}), kernel class \`${r.kernelVulnClass}\`.`,
        ...(r.aliases.length > 0 ? [`Aliases: ${r.aliases.map(a => `\`${a}\``).join(', ')}.`] : []),
        ...(r.defaultMode !== undefined ? [`Default mode: \`${r.defaultMode}\`.`] : []),
        ...(r.note !== undefined ? [r.note] : []),
        ...(dialects.length > 0 ? ['Dialects:', ...dialects] : []),
      ],
      '  ',
    ),
    `  readonly ${r.canonical}: { readonly aliases: ${unionOf(r.aliases)} }`,
  ].join('\n')
}

const API_DECLARATIONS = `
/** Opaque \`__KOVO_MINT_<hex>__\` handle; the host substitutes the secret on the wire and scrubs it from responses. */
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
  /** Settlement role tag of this exchange (custom tags are recorded verbatim). */
  role?: KovoExchangeRole | (string & {})
  /** Explore-only redirect following (the host decides whether it is allowed). */
  followRedirects?: boolean
}

interface KovoHttpRequest extends KovoHttpOptions { url: string }
/** Frozen, scrubbed response view. */
interface KovoResponse {
  readonly status: number
  readonly ok: boolean
  /** Lowercase keys; any-case lookup works. */
  readonly headers: Readonly<Record<string, string>>
  /** \`text\` is an alias of \`body\` (empty on 204 / HEAD). */
  readonly body: string; readonly text: string
  /** The broker cut the body at its response-size cap. */
  readonly bodyTruncated: boolean
  /** Pass to \`kovo.bind\` / \`kovo.adopt\`. */
  readonly exchangeId: string
  readonly location: string | null; readonly cookies: Readonly<Record<string, string>>
  header(name: string): string | undefined
  /** Structured decode (JSON, XML, RSC Flight); \`undefined\` when not structured. */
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

/** At most 3 arguments: role / json / headers go in the options object. */
type KovoVerb = (persona: KovoPersonaId, url: string, opts?: Omit<KovoHttpOptions, 'method'>) => Promise<KovoResponse>

/** A persona handle (\`kovo.personas[i].id\`) or \`'anonymous'\`. */
type KovoPersonaId = string
interface KovoPersona { readonly id: string; readonly tenant: string | null; readonly role: string | null; readonly authenticated: boolean }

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
  | { kind: 'click'; selector: string; timeoutMs?: number }
  | { kind: 'waitForSelector'; selector: string; timeoutMs?: number }
  | { kind: 'waitForXhr'; urlPattern?: string; timeoutMs?: number }
  | { kind: 'navigate'; url: string; timeoutMs?: number }
  | { kind: 'domSnapshot'; timeoutMs?: number }

/** Rendered (post-JS) page state; zero credential material. */
interface KovoBrowserVisitResult {
  readonly status: number | null; readonly finalUrl: string; readonly title: string; readonly domText: string
  /** Same-origin XHR / fetch exchanges the page issued (scrubbed request templates). */
  readonly exchanges: ReadonlyArray<{ method: string; url: string; status: number | null; [key: string]: unknown }>
  readonly console: ReadonlyArray<{ readonly type: 'error' | 'warning'; readonly text: string }>
  readonly steps: ReadonlyArray<{ kind: string; ok: boolean; detail?: string; path?: string }>
  /** True ONLY when the attestation binding received this visit's host-minted nonce. */
  readonly c8Attested: boolean
  readonly har?: { readonly path: string; readonly frames: number; readonly wireIndex: string }
}

interface KovoWsRequest {
  url: string; protocol?: string; headers?: Record<string, string>
  initMessage?: unknown; subscribeMessage?: unknown; messages?: unknown[]
  role?: KovoExchangeRole | (string & {})
  /** Stop a GraphQL-over-WS subscription after its first \`next\`. */
  untilFirstNext?: boolean
  timeoutMs?: number
}

interface KovoWsOutcome {
  readonly connected: boolean; readonly upgradeStatus: number | null; readonly subprotocol: string | null
  readonly frames: ReadonlyArray<{ readonly direction: 'sent' | 'received'; readonly data: string }>
  readonly closeCode: number | null; readonly error: string | null
  readonly graphqlWs: { readonly acked: boolean; readonly nextCount: number; readonly [key: string]: unknown } | null
}

type KovoMatrixCell<P, V, R> =
  | { readonly persona: P; readonly value: V; readonly ok: true; readonly result: R }
  | { readonly persona: P; readonly value: V; readonly ok: false; readonly error: { name: string; message: string } }

/** Explore: persistent across explore rounds; --prove: a round-local view of the frozen explore snapshot. */
interface KovoState {
  get(key: string): unknown; set(key: string, value: unknown): void; del(key: string): boolean
  keys(): string[]; all(): Record<string, unknown>
}

/** An exchangeId or a \`kovo.http\` response of this round. */
type KovoExchangeRef = string | KovoResponse

interface KovoBindSlots {
  probe?: KovoExchangeRef; victimSetup?: KovoExchangeRef; beforeRead?: KovoExchangeRef; afterRead?: KovoExchangeRef
  attackerBaseline?: KovoExchangeRef; privilegedControl?: KovoExchangeRef
  control?: KovoExchangeRef; controls?: readonly KovoExchangeRef[]
  /** RFC 6901 pointer of the secondary-FK leaf. */
  fkLeafPath?: string
  /** \`'relPath:line'\` of the white-box guard. */
  guardAnchor?: string
  guardScope?: 'target' | 'sibling'
}

/** The proof-script sandbox API (no fetch, no require, no timers, no process). */
declare const kovo: {
  /** 0 = explore round, 1 / 2 = proof rounds. */
  readonly round: 0 | 1 | 2
  /** \`--prove\` script args (e.g. statePath, tamperKind, effect, handler, mintedUrl). */
  readonly args: Readonly<Record<string, unknown>>
  /** Target origin; relative urls resolve against it. */
  readonly origin: string
  readonly origins: readonly string[]
  readonly personas: readonly KovoPersona[]
  /** Brokered HTTP (the only way to reach the target). */
  readonly http: KovoHttp
  readonly get: KovoVerb
  readonly post: KovoVerb
  readonly put: KovoVerb
  readonly patch: KovoVerb
  readonly delete: KovoVerb
  /** Live page + same-origin script assets fetched via \`kovo.get\`, searched for \`match\`. */
  fetchPageBundles(
    persona: KovoPersonaId,
    pagePath: string,
    opts?: { match?: string | RegExp; maxBundles?: number; contextChars?: number },
  ): Promise<KovoFetchPageBundlesResult>
  /** Host-minted premise material; see \`KovoMintCatalog\` for every kind. */
  mint<K extends KovoMintKind>(kind: K, opts?: KovoMintCatalog[K]['opts']): KovoMintCatalog[K]['returns']
  /** Host-brokered WebSocket conversation. */
  ws(persona: KovoPersonaId, urlOrReq: string | KovoWsRequest): Promise<KovoWsOutcome>
  ws(req: KovoWsRequest & { persona?: KovoPersonaId }): Promise<KovoWsOutcome>
  /** Cleanup run after the script ends (even on timeout / error). */
  defer(fn: () => unknown | Promise<unknown>): void
  /** Diagnostic note surfaced in the verdict hint. */
  note(label: string, detail?: unknown): void
  /** Bind recorded exchanges (exchangeId or response) to kernel slots explicitly. */
  bind(slots: KovoBindSlots): void
  /** A scalar from a recorded authenticated 2xx response: RFC 6901 pointer or dotted path. */
  adopt(exchangeIdOrResponse: KovoExchangeRef, pointer: string): string
  /** Rendered browser over the broker; rejects with \`browser_unavailable\` when the run has none. */
  readonly browser: {
    visit(
      persona: KovoPersonaId,
      url: string,
      opts?: { attest?: boolean; attestationNonce?: string; timeoutMs?: number },
    ): Promise<KovoBrowserVisitResult>
    session(persona: KovoPersonaId, url: string, steps: readonly KovoBrowserStep[]): Promise<KovoBrowserVisitResult>
  }
  /** fn(persona, value) for every combination, started at once; one settled cell each (never rejects per cell). */
  matrix<P, V, R>(personas: readonly P[], values: readonly V[], fn: (persona: P, value: V) => R | Promise<R>):
    Promise<Array<KovoMatrixCell<P, V, Awaited<R>>>>
  /** Absent in explore rounds without a scratch dir. */
  readonly state?: KovoState
}
`

/** Render the run's `kovo.d.ts` (deterministic: same catalogs, same bytes). */
export function renderKovoSdkDts(): string {
  const oracles = describeOracles()
  const dialects = oracles.flatMap(r => r.dialects)
  const modes = [
    ...dialects.map(d => d.mode),
    ...oracles.flatMap(r => (r.defaultMode ? [r.defaultMode] : [])),
  ]
  const timing = unionOf(
    oracles.filter(r => r.canonical === 'timing_dose').flatMap(r => r.dialects.map(d => d.mode)),
  )
  const mints = Object.entries(mintKindDocs(timing))
  const usedBy = (kind: string) =>
    dialects.filter(d => (d.mintKinds as readonly string[]).includes(kind)).map(d => d.id)
  return [
    docComment([
      'Kovo proof-script SDK (generated from the host catalogs at run start; read-only).',
      '',
      'Proof / explore scripts run as async script bodies in a sandbox with exactly one global API, `kovo`, plus',
      '`console`, `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `btoa` and `atob`. Submit with',
      '`kovo-run --prove --oracle <KovoOracleName>`; the host settles every verdict, the script never confirms.',
    ]),
    '',
    'interface KovoOracleCatalog {',
    oracles.map(oracleMember).join('\n'),
    '}',
    '',
    '/** Canonical `--oracle` routes. */',
    'type KovoCanonicalOracle = keyof KovoOracleCatalog',
    '/** Every name `--prove --oracle` routes: canonical names plus their aliases / sub-oracles. */',
    `type KovoOracleName = KovoCanonicalOracle | ${unionOf(oracles.flatMap(r => r.aliases))}`,
    '/** Script modes (`--mode`) the dialect catalog and route defaults declare. */',
    `type KovoProveMode = ${unionOf(modes)}`,
    '/** Dialect ids of `prove-dialects.data.json`. */',
    `type KovoProveDialectId = ${unionOf(dialects.map(d => d.id))}`,
    '',
    'interface KovoMintCatalog {',
    mints
      .map(([kind, m]) => {
        const ids = usedBy(kind)
        const lines = [m.doc, ...(ids.length > 0 ? [`Dialects: ${ids.join(', ')}.`] : [])]
        return `${docComment(lines, '  ')}\n  ${kind}: { opts: ${m.opts}; returns: ${m.returns} }`
      })
      .join('\n'),
    '}',
    '',
    '/** Every `kovo.mint(kind)` kind the host admits. */',
    'type KovoMintKind = keyof KovoMintCatalog',
    '',
    'interface KovoExchangeRoleCatalog {',
    Object.entries(EXCHANGE_ROLE_DOCS)
      .map(([role, doc]) => `${docComment([doc], '  ')}\n  ${role}: true`)
      .join('\n'),
    '}',
    '',
    '/** Role tags the host settlements read (`kovo.http(..., { role })`). */',
    'type KovoExchangeRole = keyof KovoExchangeRoleCatalog',
    API_DECLARATIONS,
  ].join('\n')
}
