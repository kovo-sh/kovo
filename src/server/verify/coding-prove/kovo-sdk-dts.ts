/**
 * The proof-script SDK declaration file (`kovo.d.ts`) a worker reads from the run-shared plane
 * (`/kovo-shared/kovo-sdk/kovo.d.ts`, `layer: verify`): `SDK_SURFACE_SPEC` (the `kovo.*` sandbox API
 * `openRoundSandbox` builds) rendered as an ambient `declare global { const kovo: KovoSandbox }` module, with one
 * `KovoMintCatalog` entry per mint kind and the oracle / dialect / mode unions joined from the ONE
 * oracle manifest (`describeOracles()` over `ORACLE_SPEC_REGISTRY`). Each oracle's contract (modes, roles, mints,
 * params, example) and the docs of the role tags its modes read live in `/kovo-sdk/oracles/<canonical>.md`
 * (`kovo-sdk-oracle-docs.ts`), never here.
 *
 * Documentation only: nothing here admits, routes, or settles anything (the host stays the sole validator and every
 * misuse still fails closed as `sandbox_api_misuse`). Workers open it on demand with `cat` / `rg`, so the prompt never
 * carries it.
 */
import { renderKovoRunArgs } from './kovo-run-grammar.ts'
import { KOVO_SDK_ORACLE_DOCS_DIR } from './kovo-sdk-oracle-docs.ts'
import { ORACLE_SPEC_REGISTRY } from './oracle-spec-registry.ts'
import { describeOracles } from './prove-oracle-routing.ts'
import { modeRoles } from './prove-explicit-binding-keys.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'
import { unionOf, type SdkMintSpec } from './sdk-surface-types.ts'
import { KOVO_CROSS_SITE_DECLARATIONS } from './sdk-cross-site-spec.ts'
import { KOVO_TARGET_LOGS_DECLARATIONS } from './sdk-logs-spec.ts'
import { PROVE_SDK_DOCS_DIRNAME, renderProveSdkDocs } from './prove-sdk-docs.ts'
import { renderKovoPagePolicyDts } from './prove-page-policy.ts'
import { KOVO_AUTH_JAR_DECLARATIONS, KOVO_CSRF_BINDING_DECLARATIONS } from './sdk-auth-jar-spec.ts'
import { personaIdDeclaration, UNBOUND_PERSONAS } from './sdk-persona-ids.ts'
import { KOVO_CORE_MEMBERS } from './sdk-prove-spec.ts'

const docComment = (lines: readonly string[], indent = ''): string =>
  [
    `${indent}/**`,
    ...lines
      .flatMap(l => l.split('\n'))
      .map(l => `${indent} * ${l.replaceAll('*/', '*\\/')}`.trimEnd()),
    `${indent} */`,
  ].join('\n')

/** One-line doc comment (`/** text *\/`) for a short single-line doc. */
const lineDoc = (text: string, indent = ''): string =>
  `${indent}/** ${text.replaceAll('*/', '*\\/')} */`

/** The calls a proof is written with, first in both `kovo.d.ts` files: a `head -25` of either shows them. */
const START_HERE: readonly string[] = [
  'Start here (`owner`, `outsider`, `anon` are `kovo.users` members; every type is declared in the full file):',
  '  await kovo.control(() => owner.fetch(url, init)); const { probe } = await kovo.probe(() => outsider.fetch(url, init))',
  '  await kovo.crossSite.submitForm(owner, { action, fields }); await kovo.crossSite.ws(owner, { url, messages })',
  "  const jar = kovo.jar({ bearer: '/access_token', from?, header?, scheme? }) // KovoAuthJarOptions; await jar.fetch(url, init)",
  '  const out = await kovo.ws(owner, { url, messages }); const page = await owner.newPage()',
]

/** Every role tag an `ORACLE_SPEC_REGISTRY` mode reads (documented in that oracle's `oracles/<canonical>.md`). */
const REGISTRY_ROLES: ReadonlySet<string> = new Set(
  ORACLE_SPEC_REGISTRY.flatMap(s => s.modes.flatMap(m => modeRoles(m))),
)

/** `KovoMintCatalog` entry: the kind's `opts` / `returns` types (one generic `kovo.mint` signature reads them). */
const mintCatalogEntry = (kind: string, m: SdkMintSpec): string =>
  `${docComment([m.doc], '  ')}\n  ${kind}: { opts: ${m.opts}; returns: ${m.returns} }`

/** The realm `archive` global (`installProveBinaryRealm`): byte-deterministic archives for upload bodies. */
const ARCHIVE_DECLARATIONS = [
  '/** One archive entry: `name` is written byte-exact (UTF-8, never normalized; `../x` stays `../x`). */',
  'interface KovoArchiveEntry {',
  '  readonly name: string',
  '  readonly data: string | ArrayBuffer | ArrayBufferView | Blob',
  '}',
  docComment([
    'Archive bytes for a `user.fetch` upload (e.g. `new Blob([archive.zip(entries)])` in a `FormData`). An archive',
    'over the request body bound throws `request_body_too_large`.',
  ]),
  'interface KovoArchive {',
  '  /** Stored (uncompressed) ZIP with exact entry names, CRC-32 and a fixed 1980-01-01 timestamp. */',
  '  zip(entries: readonly KovoArchiveEntry[]): Uint8Array<ArrayBuffer>',
  "  /** POSIX ustar TAR (regular files, mode 0644, mtime 0); names over 100 bytes split at a '/' into the prefix. */",
  '  tar(entries: readonly KovoArchiveEntry[]): Uint8Array<ArrayBuffer>',
  '}',
  'const archive: KovoArchive',
  '',
].join('\n')

/** `KovoJar.fetch` also takes a captured `KovoPageRequest` (one union signature, so interface merging never shadows it). */
const JAR_FETCH = 'fetch(url: string | URL, init?: KovoFetchInit): Promise<KovoResponse>'
const supportDeclarations = (decl: string): string => {
  if (!decl.includes(JAR_FETCH))
    throw new Error(`kovo.d.ts: KovoJar lost its "${JAR_FETCH}" signature`)
  return decl.replace(
    JAR_FETCH,
    JAR_FETCH.replace('url: string | URL', 'url: string | URL | KovoPageRequest'),
  )
}

/** The static `kovo.d.ts` with `personaIds` as its one per-run declaration (deterministic: same catalogs, same bytes). */
function sdkDts(personaIds: string): string {
  const oracles = describeOracles()
  const dialects = oracles.flatMap(r => r.dialects)
  const modes = [
    ...dialects.map(d => d.mode),
    ...oracles.flatMap(r => (r.defaultMode ? [r.defaultMode] : [])),
  ]
  const timing = oracles
    .filter(r => r.canonical === 'timing_dose')
    .flatMap(r => r.dialects.map(d => d.mode))
  const mintEntries = Object.entries(SDK_SURFACE_SPEC.mints)
  const optsRequired = mintEntries.filter(([, m]) => m.optsRequired).map(([kind]) => kind)
  const members = Object.entries(SDK_SURFACE_SPEC.members).map(
    ([name, m]) =>
      `${docComment(m.doc, '  ')}\n  readonly ${name}${m.optional ? '?' : ''}: ${m.type}`,
  )
  return [
    docComment([
      'Kovo proof-script SDK (generated from the host catalogs at run start; read-only).',
      ...START_HERE,
      '',
      'Proof / explore scripts run as async script bodies in a sandbox with exactly one global API, `kovo`, plus',
      '`console`, `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `btoa`, `atob`, `Buffer`, `Blob`, `File`,',
      '`FormData`, an inert read-only `DOMParser`, the global `afterEach(fn)` cleanup hook, a deterministic',
      '`crypto.subtle` (digest / importKey / exportKey / sign / verify / encrypt / decrypt / deriveBits; no key',
      'generation, no `getRandomValues`: mint unique values with `kovo.mint`), and `archive` (exact-name ZIP / TAR',
      'bytes). The host settles every verdict; the script never confirms. Run every script with ONE command:',
      `  kovo-run ${renderKovoRunArgs()} <<'EOF' ... EOF`,
      'A script calling `kovo.probe(...)` is a proof (two fresh isolated rounds, no flag needed); `--oracle <o>`',
      '(o = `KovoOracleName`, `--mode` = `KovoProveMode`) names one oracle family; any other script explores once.',
      'Write a proof as `kovo.setup` / `kovo.control` / `kovo.probe` blocks over `user.fetch` and `user.newPage()`;',
      "`kovo.control('<slot>', fn)` fills the settlement slots an oracle mode names.",
      'Runnable proof scripts per OWASP Top 10 class / oracle: /kovo-sdk/examples/index.md.',
    ]),
    'export {}',
    '',
    'declare global {',
    '/** The proof-script sandbox API (no fetch, no require, no process; `setTimeout` / `clearTimeout` are standard). */',
    'interface KovoSandbox {',
    members.join('\n'),
    '}',
    '',
    'const kovo: KovoSandbox',
    '/**',
    ' * Register a cleanup that runs AFTER the host settles the verdict (LIFO, on every round). Its requests never join',
    ' * the settled transcript; a non-2xx response, a throw or a timeout is listed in `cleanup_warnings`. Undo',
    ' * writes here, never in a `finally` before settlement (`post_probe_mutation_before_settlement`). `mutatedUsers`:',
    ' * every user that sent a state-changing request in the settled round (a host-synthesized twin included).',
    ' */',
    'function afterEach(fn: (ctx: { readonly mutatedUsers: readonly KovoUser[] }) => unknown): void',
    '',
    lineDoc(
      `Canonical \`kovo-run --oracle <o>\` routes; contracts: /kovo-sdk/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md.`,
    ),
    `type KovoCanonicalOracle = ${unionOf(oracles.map(r => r.canonical))}`,
    '/** Every name `kovo-run --oracle <o>` routes: canonical names plus their aliases / sub-oracles. */',
    `type KovoOracleName = KovoCanonicalOracle | ${unionOf(oracles.flatMap(r => r.aliases))}`,
    '/** Script modes (`--mode`) the dialect catalog and route defaults declare. */',
    `type KovoProveMode = ${unionOf(modes)}`,
    '/** `kovo.mint("timingDose", { mechanism })` mechanisms (the timing_dose dialect modes). */',
    `type KovoTimingMechanism = ${unionOf(timing)}`,
    '',
    'interface KovoMintCatalog {',
    mintEntries.map(([kind, m]) => mintCatalogEntry(kind, m)).join('\n'),
    '}',
    '',
    '/** Every `kovo.mint(kind)` kind the host admits. */',
    'type KovoMintKind = keyof KovoMintCatalog',
    '/** Kinds the host rejects without `opts`. */',
    `type KovoMintOptsRequired = ${unionOf(optsRequired)}`,
    '/**',
    ' * `kovo.mint(kind, opts)` (types from `KovoMintCatalog[kind]`; `opts` required for `KovoMintOptsRequired`).',
    ' * The set is closed: an unknown kind or option key is refused.',
    ' */',
    'interface KovoMint {',
    '  <K extends KovoMintKind>(',
    '    kind: K,',
    "    ...opts: K extends KovoMintOptsRequired ? [opts: KovoMintCatalog[K]['opts']] : [opts?: KovoMintCatalog[K]['opts']]",
    "  ): KovoMintCatalog[K]['returns']",
    '}',
    '',
    docComment([
      "Settlement slots the host reads (`kovo.control('<slot>', fn)`; `kovo.probe` fills `probe`). Each oracle mode's slots and docs:",
      `the "Slots" section of /kovo-sdk/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md. Tags no oracle mode reads:`,
      ...Object.entries(SDK_SURFACE_SPEC.exchangeRoles)
        .filter(([role]) => !REGISTRY_ROLES.has(role))
        .map(([role, doc]) => `- \`${role}\`: ${doc}`),
    ]),
    `type KovoExchangeRole = ${unionOf([...new Set([...Object.keys(SDK_SURFACE_SPEC.exchangeRoles), ...REGISTRY_ROLES])].sort())}`,
    supportDeclarations(SDK_SURFACE_SPEC.supportDeclarations),
    personaIds,
    ARCHIVE_DECLARATIONS,
    renderKovoPagePolicyDts(),
    KOVO_CROSS_SITE_DECLARATIONS,
    KOVO_TARGET_LOGS_DECLARATIONS,
    KOVO_AUTH_JAR_DECLARATIONS,
    KOVO_CSRF_BINDING_DECLARATIONS,
    '}',
    '',
  ].join('\n')
}

/** The generated `kovo.d.ts` of no particular run (docs, evals): `KovoPersonaId` is any string. */
export const renderKovoSdkDts = (): string => sdkDts(personaIdDeclaration(UNBOUND_PERSONAS))

/** One run's `kovo.d.ts` (the run-shared plane's `kovo-sdk/kovo.d.ts`): `KovoPersonaId` is its closed roster union. */
export const renderRunKovoSdkDts = (personaIds: readonly string[]): string =>
  sdkDts(personaIdDeclaration({ kind: 'run', ids: personaIds }))

/** The run-independent declarations: every type but `KovoPersonaId` (the preflight declares it in a file of its own). */
export const renderKovoSdkBaseDts = (): string => sdkDts('')

/** The full declarations, relative to the slim index at `/kovo-shared/kovo.d.ts` (`/kovo-shared/kovo-sdk/kovo.d.ts`). */
const FULL_DTS_FROM_SHARED = './kovo-sdk/kovo.d.ts'

/**
 * Render the compact `/kovo-shared/kovo.d.ts` entry point: one line per live `kovo.*` member (its exact
 * `SDK_SURFACE_SPEC` type), the `KovoCanonicalOracle` names, the mint kinds, and the topic doc files. It
 * re-declares the `KovoSandbox` members over a `/// <reference>` to the full declarations, so a type-checked index fails
 * on any drift between the two (`tests/kovo-sdk-dts-contract.test.ts`).
 * Supporting `Kovo*` types, `KovoMintCatalog` and every doc comment stay in `/kovo-sdk/kovo.d.ts` and
 * `/kovo-shared/docs/*.md`.
 */
export function renderSlimKovoSdkDts(): string {
  const members = Object.entries(SDK_SURFACE_SPEC.members).map(
    ([name, m]) => `  readonly ${name}${m.optional ? '?' : ''}: ${m.type}`,
  )
  const docs = renderProveSdkDocs().map(d => d.file)
  return [
    `/// <reference path="${FULL_DTS_FROM_SHARED}" />`,
    docComment([
      'Kovo proof-script SDK index (generated at run start; read-only): the `kovo.*` members with their exact types.',
      ...START_HERE,
      `Core (with \`user.fetch\` / \`user.newPage()\`): ${KOVO_CORE_MEMBERS.join(', ')}; the rest serve the oracles that name them.`,
      'Full declarations (every `Kovo*` type, `KovoMintCatalog`, member docs): /kovo-sdk/kovo.d.ts.',
      `Topic docs (/kovo-shared/${PROVE_SDK_DOCS_DIRNAME}/): ${docs.join(', ')}.`,
      `Oracle contracts: /kovo-sdk/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md. Run every script with ONE command:`,
      `  kovo-run ${renderKovoRunArgs()} <<'EOF' ... EOF`,
      `\`KovoCanonicalOracle\` (\`--oracle <o>\`): ${describeOracles()
        .map(r => r.canonical)
        .join(' | ')}.`,
      `\`kovo.mint(kind, opts?)\` kinds: ${Object.keys(SDK_SURFACE_SPEC.mints).join(', ')}.`,
    ]),
    'export {}',
    '',
    'declare global {',
    'interface KovoSandbox {',
    members.join('\n'),
    '}',
    '}',
    '',
  ].join('\n')
}
