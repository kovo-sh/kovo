/**
 * The proof-script SDK declaration file (`kovo.d.ts`) a worker reads from the run-shared plane
 * (`/kovo-shared/kovo-sdk/kovo.d.ts`, `layer: verify`): `SDK_SURFACE_SPEC` (the `kovo.*` sandbox API
 * `openRoundSandbox` builds) rendered as an ambient `declare global { const kovo: KovoSandbox }` module, with one
 * keyed `kovo.mint(kind, opts)` overload per mint kind and the oracle / dialect / mode unions joined from the ONE
 * oracle manifest (`describeOracles()` over `ORACLE_SPEC_REGISTRY`). Each oracle's contract (modes, roles, mints,
 * params, example) and the docs of the role tags its modes read live in `/kovo-sdk/oracles/<canonical>.md`
 * (`kovo-sdk-oracle-docs.ts`), never here.
 *
 * Documentation only: nothing here admits, routes, or settles anything (the host stays the sole validator and every
 * misuse still fails closed as `sandbox_api_misuse`). Workers open it on demand with `cat` / `rg`, so the prompt never
 * carries it.
 */
import { renderKovoRunProveArgs } from './kovo-run-grammar.ts'
import { KOVO_SDK_ORACLE_DOCS_DIR } from './kovo-sdk-oracle-docs.ts'
import { ORACLE_SPEC_REGISTRY } from './oracle-spec-registry.ts'
import { describeOracles } from './prove-oracle-routing.ts'
import { modeRoles } from './sdk-exchange-roles.ts'
import { SDK_SURFACE_SPEC, unionOf, type SdkMintSpec } from './sdk-surface-spec.ts'
import { KOVO_PAGE_DECLARATIONS } from './prove-sdk-docs.ts'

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
    'Archive bytes for a `kovo.http` upload (e.g. `new Blob([archive.zip(entries)])` in a `FormData`). An archive',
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

/**
 * The realm `DOMParser` / `FormData` globals (`prove-dom-linkedom.ts`, `prove-form-carriers.ts`): a compact, read-only
 * Web Platform subset (no mutators exist in the realm, so none are declared).
 */
export const DOM_FORM_DECLARATIONS = `/** Read-only inert DOM (no script runs). */
interface ParentNode { querySelector(s: string): Element | null; querySelectorAll(s: string): readonly Element[] }
interface Element extends ParentNode {
  readonly tagName: string; readonly id: string; readonly name: string; readonly value: string
  readonly checked: boolean; readonly textContent: string; readonly form: Element | null
  readonly elements: readonly Element[]; getAttribute(name: string): string | null; closest(s: string): Element | null
}
interface Document extends ParentNode { readonly title: string; readonly forms: readonly Element[] }
const DOMParser: { new (): { parseFromString(text: string, type: string): Document } }
/** kovo.http: \`{ body: fd }\` multipart, \`{ form: fd }\` url-encoded (a File throws). */
interface FormData {
  append(name: string, value: string | Blob, filename?: string): void; get(name: string): string | File | null
  set(name: string, value: string | Blob, filename?: string): void; delete(name: string): void
}
const FormData: { new (form?: Element, submitter?: Element | null): FormData }
`

/** Render the run's `kovo.d.ts` (deterministic: same catalogs, same bytes). */
export function renderKovoSdkDts(): string {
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
      '',
      'Proof / explore scripts run as async script bodies in a sandbox with exactly one global API, `kovo`, plus',
      '`console`, `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `btoa`, `atob`, `Buffer`, `Blob`, `File`',
      'and `FormData` (`{ body: fd }` is sent as multipart, `{ form: fd }` url-encoded, a `Blob` body as bytes;',
      '`new FormData(form)` reads a form parsed by the read-only, inert `DOMParser`), the global `afterEach(fn)`',
      'cleanup hook, a deterministic `crypto.subtle` (digest / importKey / exportKey / sign / verify / encrypt /',
      'decrypt / deriveBits; no key generation, no `getRandomValues`: mint unique values with `kovo.mint`), and',
      '`archive` (exact-name ZIP / TAR bytes). The host settles every verdict; the script never confirms. Submit with',
      '(oracle = `KovoOracleName`, mode = `KovoProveMode`):',
      `  kovo-run --prove ${renderKovoRunProveArgs()}`,
      'Runnable proof scripts per OWASP Top 10 class / oracle: /kovo-sdk/examples/index.md.',
    ]),
    'export {}',
    '',
    'declare global {',
    lineDoc(
      `Canonical \`kovo-run --prove <oracle>\` routes; contracts: /kovo-sdk/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md.`,
    ),
    `type KovoCanonicalOracle = ${unionOf(oracles.map(r => r.canonical))}`,
    '/** Every name `kovo-run --prove <oracle>` routes: canonical names plus their aliases / sub-oracles. */',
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
    ' * `kovo.mint(kind, opts)` (types from `KovoMintCatalog[kind]`; `opts` required for `KovoMintOptsRequired`) + the',
    ' * typed `kovo.mint.*` methods below. The set is closed: never invent a domain mint (`kovo.mint.invoice()` is not a',
    ' * function).',
    ' */',
    'interface KovoMint {',
    "  <K extends KovoMintOptsRequired>(kind: K, opts: KovoMintCatalog[K]['opts']): KovoMintCatalog[K]['returns']",
    "  <K extends Exclude<KovoMintKind, KovoMintOptsRequired>>(kind: K, opts?: KovoMintCatalog[K]['opts']): KovoMintCatalog[K]['returns']",
    Object.values(SDK_SURFACE_SPEC.typedMints)
      .map(t => `${docComment([t.doc], '  ')}\n  ${t.signature}`)
      .join('\n'),
    '}',
    '',
    docComment([
      "Role tags the host settlements read (`kovo.http(..., { role })`). Each oracle mode's roles and their docs:",
      `the "Role tags" section of /kovo-sdk/${KOVO_SDK_ORACLE_DOCS_DIR}/<oracle>.md. Tags no oracle mode reads:`,
      ...Object.entries(SDK_SURFACE_SPEC.exchangeRoles)
        .filter(([role]) => !REGISTRY_ROLES.has(role))
        .map(([role, doc]) => `- \`${role}\`: ${doc}`),
    ]),
    `type KovoExchangeRole = ${unionOf([...new Set([...Object.keys(SDK_SURFACE_SPEC.exchangeRoles), ...REGISTRY_ROLES])].sort())}`,
    SDK_SURFACE_SPEC.supportDeclarations,
    ARCHIVE_DECLARATIONS,
    DOM_FORM_DECLARATIONS,
    KOVO_PAGE_DECLARATIONS,
    '/** The proof-script sandbox API (no fetch, no require, no timers, no process). */',
    'interface KovoSandbox {',
    members.join('\n'),
    '}',
    '',
    'const kovo: KovoSandbox',
    '/**',
    ' * Register a cleanup that runs AFTER the host settles the verdict (LIFO, on every round). Its requests never join',
    ' * the settled transcript; a non-2xx response or a throw is reported in `cleanup_warnings`, never swallowed. Undo',
    ' * writes here, never in a `finally` before settlement (`post_probe_mutation_before_settlement`).',
    ' */',
    'function afterEach(fn: () => unknown): void',
    '}',
    '',
  ].join('\n')
}
