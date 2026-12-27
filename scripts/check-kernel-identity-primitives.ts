#!/usr/bin/env node
/**
 * C79-W0D2-IDENTITY-PRIMITIVE-RATCHET: shrink-only kernel identity-primitive ratchet (syntax-only, one parse per file).
 *
 * Scans every file listed in `scripts/kernel-manifest.json` for two failure classes that circumvent the ONE identity
 * primitive table in `src/server/core/ports/kernel-host-ports.ts`:
 *   - `anonLabelTable`: an ad-hoc unauthenticated-label table: an array literal (incl. `new Set([...])` arguments) with a
 *     string element that is an unauthenticated persona alias, or a regex literal whose alphabetic tokens include one.
 *   - `anonLabelCompare`: an ad-hoc unauthenticated-label test: `x === '<alias>'` (any (in)equality operator) or
 *     `case '<alias>':`. Route through `isUnauthenticatedPersonaId` / `canonicalPersonaId` instead.
 *   - `tolerantIdentity`: a fail-open identity comparison on an `actor` / `handle` / `tenantId` / `ownerId` read (or a
 *     camel-suffixed `...Actor` / `...Handle` / `...TenantId` / `...OwnerId`):
 *       * a guarded inequality `a && b && a !== b` (a truthiness / non-blank conjunct of a compared operand in the same
 *         `&&` chain), or its De Morgan twin `!a || !b || a === b`: a blank side silently reads as "same principal";
 *       * an empty-string fallthrough `(a ?? '') === b` / `(a || '') !== (b || '')`: two blanks compare equal.
 * The alias vocabulary is read from the primitive file's AST at run time (never duplicated here), minus labels that are
 * also `TypedOutcome` kind tags in `wire-outcome.ts` (a denial outcome, not a persona); an unreadable table fails
 * closed (exit 2). Per-file counts are pinned in the shrink-only `scripts/kernel-identity-primitives-baseline.json`
 * (`pins.<kind>.<file>`): a file above its pin (or unpinned with sites) fails; a pin above the current count is stale
 * and fails until pruned with `--write-baseline`, which only ever lowers pins.
 * Conserved mass: a validated `liveShimUntil` split (`scripts/path-moves.json` + `path-moves.d/`) is ONE pooled group per
 * kind (`sum(from, ...targets) <= pin(from) + pins(targets)`), so a verbatim monolith split passes with zero baseline
 * churn; +1 site anywhere in the group, or any site in a file outside every group, still fails. `--write-baseline`
 * re-keys a non-grown group onto its members' current counts (never raising the group total).
 *
 * QA-4C9322568-FLUSH1-DUP-QUERY-KEYS: a zero-tolerance `firstWinsQueryRead` ban rides the same scan: `.get(...)` on a
 * `URLSearchParams` receiver (`new URLSearchParams(..)`, `<x>.searchParams`, or a local / parameter bound to either or
 * annotated `URLSearchParams`) silently folds a repeated query key to its FIRST value, while WHATWG/Rack/Express servers
 * read the LAST one; credit-side identity binds through the one `DecodedParamPlane` (`sameQueryReading` /
 * `sameBodyReading` in `share-grant-visibility.ts`). Legacy non-credit sites are exact-pinned in
 * {@link FIRST_WINS_QUERY_READ_LEGACY} (growth fails; a pin above the count of an existing file is stale and fails).
 * QA-A306F7B55: a `lossyQueryMap` ban rides it too: a `for..of` over `URLSearchParams` pairs storing into a case-folded
 * key it never tests first (`out[k.toLowerCase()] = v`, `m.set(lk, v)`: a case / whitespace variant duplicate wins
 * last). Pins: {@link LOSSY_QUERY_MAP_LEGACY}. Sorted query pairs are banned by ONE guard: rule 10 `sorted-query-pairs`
 * of `scripts/check-lossless-binding-firewall.ts` (never re-detected here).
 * QA-61AB3307A: a `localQueryParser` ban: outside the {@link QUERY_CODEC_OWNERS} no kernel file declares a retired
 * `parseQueryMap` / `canonicalQueryPairs`, folds `URLSearchParams` / `.split('&')` pairs through `Object.fromEntries` /
 * `new Map`, or stores them by key in a `for..of` that neither tests (`has` / `in`) nor accumulates (`get`) first.
 * Pins: {@link LOCAL_QUERY_PARSER_LEGACY}.
 *
 * The two per-file scans live in `scripts/lib/kernel-identity-sites.ts` and `scripts/lib/kernel-query-reads.ts` (with the
 * query pins); this file owns the vocabulary, the baseline, the verdict and the CLI.
 *
 * Usage: node scripts/check-kernel-identity-primitives.ts [--json] [--root <dir>] [--write-baseline]
 */
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { comparePooledCounts, loadLiveShimPooling, pooledGroupLabel } from './lib/path-aliases.ts'
import type { LiveShimPooling } from './lib/path-aliases.ts'
import { SITE_KINDS, findIdentitySites, normalizeLabel } from './lib/kernel-identity-sites.ts'
import type { IdentitySite, SiteKind } from './lib/kernel-identity-sites.ts'
import {
  FIRST_WINS_QUERY_READ_LEGACY,
  LOCAL_QUERY_PARSER_LEGACY,
  LOSSY_QUERY_MAP_LEGACY,
  querySites,
} from './lib/kernel-query-reads.ts'
import type { FirstWinsQueryRead } from './lib/kernel-query-reads.ts'

export { SITE_KINDS, findIdentitySites } from './lib/kernel-identity-sites.ts'
export type { IdentitySite, SiteKind } from './lib/kernel-identity-sites.ts'
export { findFirstWinsQueryReads } from './lib/kernel-query-reads.ts'
export type { FirstWinsQueryRead } from './lib/kernel-query-reads.ts'

export const BASELINE_FILE = 'scripts/kernel-identity-primitives-baseline.json'
export const MANIFEST_FILE = 'scripts/kernel-manifest.json'
export const PRIMITIVE_FILE = 'src/server/core/ports/kernel-host-ports.ts'
/** The alias table + canonical id declared by {@link PRIMITIVE_FILE}. */
/**
 * Canonical identity-ADT owners exempt from the scan: the alias table itself and the `PrincipalBinding` union, whose
 * `kind: 'anonymous'` tag is the typed replacement for ad-hoc label compares.
 */
const IDENTITY_ADT_OWNERS: ReadonlySet<string> = new Set([
  PRIMITIVE_FILE,
  'src/server/core/auth/principal-binding.ts',
])
const ALIAS_TABLE_NAME = 'UNAUTHENTICATED_PERSONA_ALIASES'
const CANONICAL_ID_NAME = 'ANONYMOUS_PERSONA'
/** The typed-outcome union: its `kind` tags are a denial vocabulary, never persona labels (see readAliasVocabulary). */
export const OUTCOME_FILE = 'src/server/protocol/wire-outcome.ts'
const OUTCOME_TYPE_NAME = 'TypedOutcome'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export type KindCounts = Record<SiteKind, Record<string, number>>

export interface IdentityReport {
  readonly ok: boolean
  readonly scannedFiles: number
  /** Non-zero per-file counts per kind. */
  readonly counts: KindCounts
  readonly sites: IdentitySite[]
  /** Raw first-wins query reads (legacy-pinned ones included). */
  readonly firstWinsQueryReads: FirstWinsQueryRead[]
  /** Raw lossy query maps (legacy-pinned ones included). */
  readonly lossyQueryMaps: FirstWinsQueryRead[]
  /** Raw local query-pair parsers (legacy-pinned ones included). */
  readonly localQueryParsers: FirstWinsQueryRead[]
  readonly errors: string[]
}

interface Baseline {
  readonly version: 1
  readonly description: string
  readonly primitive: string
  readonly pins: KindCounts
}

const emptyCounts = (): KindCounts => ({
  anonLabelTable: {},
  anonLabelCompare: {},
  tolerantIdentity: {},
})

const unwrap = unwrapExpression

const parseRepoFile = (root: string, rel: string, what: string): ts.SourceFile => {
  const path = join(root, rel)
  if (!existsSync(path)) throw new Error(`${rel} is missing (${what})`)
  return ts.createSourceFile(rel, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
}

/** The `kind` string-literal tags of the `TypedOutcome` union in {@link OUTCOME_FILE}. Throws when absent. */
export function readOutcomeKinds(root: string): ReadonlySet<string> {
  const sf = parseRepoFile(root, OUTCOME_FILE, 'typed-outcome union')
  const kinds = new Set<string>()
  const collect = (n: ts.Node): void => {
    if (
      ts.isPropertySignature(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === 'kind' &&
      n.type &&
      ts.isLiteralTypeNode(n.type) &&
      ts.isStringLiteral(n.type.literal)
    )
      kinds.add(normalizeLabel(n.type.literal.text))
    ts.forEachChild(n, collect)
  }
  for (const st of sf.statements)
    if (ts.isTypeAliasDeclaration(st) && st.name.text === OUTCOME_TYPE_NAME) collect(st.type)
  if (kinds.size === 0)
    throw new Error(`${OUTCOME_FILE}: cannot read ${OUTCOME_TYPE_NAME} kind tags (union moved?)`)
  return kinds
}

/**
 * The unauthenticated persona-label vocabulary, read structurally from the primitive file: the string elements of the
 * `UNAUTHENTICATED_PERSONA_ALIASES` table plus the `ANONYMOUS_PERSONA` literal, minus every label that is also a
 * `TypedOutcome` kind tag (`'unauthenticated'` is a denial outcome far more often than a persona id, so a literal of it
 * is syntactically ambiguous and never counted). Throws (fail closed) when either table is unreadable.
 */
export function readAliasVocabulary(root: string): ReadonlySet<string> {
  const sf = parseRepoFile(root, PRIMITIVE_FILE, 'identity primitive table')
  const aliases = new Set<string>()
  let canonical: string | null = null
  let tableSeen = false
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = unwrap(n.initializer)
      if (n.name.text === CANONICAL_ID_NAME && ts.isStringLiteralLike(init)) canonical = init.text
      if (n.name.text === ALIAS_TABLE_NAME) {
        tableSeen = true
        const arr =
          ts.isNewExpression(init) && init.arguments?.length === 1
            ? unwrap(init.arguments[0]!)
            : init
        if (ts.isArrayLiteralExpression(arr))
          for (const el of arr.elements) {
            const v = unwrap(el as ts.Expression)
            if (ts.isStringLiteralLike(v)) aliases.add(normalizeLabel(v.text))
          }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  if (canonical === null || !tableSeen)
    throw new Error(
      `${PRIMITIVE_FILE}: cannot read ${CANONICAL_ID_NAME} / ${ALIAS_TABLE_NAME} (identity table moved?)`,
    )
  aliases.add(normalizeLabel(canonical))
  aliases.delete('')
  for (const k of readOutcomeKinds(root)) aliases.delete(k)
  if (aliases.size === 0)
    throw new Error(`${PRIMITIVE_FILE}: no unambiguous persona alias left to scan for`)
  return aliases
}

type QueryRule = readonly [kind: string, pins: Readonly<Record<string, number>>, remedy: string]
/** Errors for query sites above their legacy pin (default 0) or a stale pin on an existing scanned file. */
function judgeQuerySites(
  root: string,
  files: readonly string[],
  reads: readonly FirstWinsQueryRead[],
  [kind, pins, remedy]: QueryRule,
): string[] {
  const errors: string[] = []
  for (const f of [...new Set([...files, ...Object.keys(pins)])].sort()) {
    const here = reads.filter(r => r.file === f)
    const pin = pins[f] ?? 0
    if (here.length > pin)
      errors.push(
        `${f}: ${here.length} ${kind} site(s) > allowed ${pin}; ${remedy}:\n    ` +
          here.map(r => `${r.file}:${r.line} ${r.detail}`).join('\n    '),
      )
    else if (here.length < pin && files.includes(f) && existsSync(join(root, f)))
      errors.push(`${f}: ${kind} legacy pin ${pin} is stale (now ${here.length}); lower its pin`)
  }
  return errors
}
const QUERY_REMEDY =
  'read query identity through the DecodedParamPlane (wire order, repeated keys kept)'
const QUERY_RULES: readonly QueryRule[] = [
  [
    'firstWinsQueryRead',
    FIRST_WINS_QUERY_READ_LEGACY,
    `${QUERY_REMEDY}, never URLSearchParams#get`,
  ],
  ['lossyQueryMap', LOSSY_QUERY_MAP_LEGACY, `${QUERY_REMEDY}, never a case-folded map`],
  [
    'localQueryParser',
    LOCAL_QUERY_PARSER_LEGACY,
    `${QUERY_REMEDY}: decodeUrlencodedPlane (kernel/support/decoded-request-plane.ts), never a local parser`,
  ],
]

/** The `.ts` files listed in the kernel manifest (the primitive file itself is exempt). */
export function listKernelFiles(root: string): string[] {
  const path = join(root, MANIFEST_FILE)
  if (!existsSync(path)) throw new Error(`${MANIFEST_FILE} is missing`)
  const raw = JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }
  if (!Array.isArray(raw.files) || !raw.files.every(f => typeof f === 'string'))
    throw new Error(`${MANIFEST_FILE}: expected { files: string[] }`)
  const files = (raw.files as string[]).filter(
    f => f.endsWith('.ts') && !IDENTITY_ADT_OWNERS.has(f),
  )
  const missing = files.filter(f => !existsSync(join(root, f)))
  if (missing.length > 0)
    throw new Error(`${MANIFEST_FILE} lists missing file(s): ${missing.join(', ')}`)
  return [...files].sort()
}

const pinMap = (v: unknown): v is Record<string, number> =>
  !!v &&
  typeof v === 'object' &&
  Object.values(v).every(n => Number.isSafeInteger(n) && (n as number) > 0)

function readBaseline(root: string): Baseline {
  const path = join(root, BASELINE_FILE)
  if (!existsSync(path)) throw new Error(`${BASELINE_FILE} is missing`)
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<Baseline> | null
  const pins = raw?.pins as Partial<KindCounts> | undefined
  if (
    !raw ||
    raw.version !== 1 ||
    typeof raw.description !== 'string' ||
    raw.primitive !== PRIMITIVE_FILE ||
    !pins ||
    Object.keys(pins).some(k => !(SITE_KINDS as readonly string[]).includes(k)) ||
    !SITE_KINDS.every(k => pinMap(pins[k]))
  )
    throw new Error(
      `${BASELINE_FILE}: expected { version: 1, description, primitive: '${PRIMITIVE_FILE}', pins: { ${SITE_KINDS.join(' | ')}: { <file>: <positive int> } } }`,
    )
  for (const k of SITE_KINDS) {
    const keys = Object.keys(pins[k]!)
    if (keys.join('\n') !== [...keys].sort().join('\n'))
      throw new Error(`${BASELINE_FILE}: pins.${k} are not sorted`)
  }
  return raw as Baseline
}

const REMEDY: Record<SiteKind, string> = {
  anonLabelTable: `use the one alias table in ${PRIMITIVE_FILE} (isUnauthenticatedPersonaId / canonicalPersonaId)`,
  anonLabelCompare: `test through isUnauthenticatedPersonaId / canonicalPersonaId (${PRIMITIVE_FILE})`,
  tolerantIdentity:
    'compare identities fail-closed: a blank side must veto, never read as "same principal"',
}

function scan(root: string): {
  files: string[]
  sites: IdentitySite[]
  counts: KindCounts
  reads: FirstWinsQueryRead[]
  maps: FirstWinsQueryRead[]
  parsers: FirstWinsQueryRead[]
} {
  const aliases = readAliasVocabulary(root)
  const files = listKernelFiles(root)
  const texts = files.map(f => [f, readFileSync(join(root, f), 'utf8')] as const)
  const sites = texts.flatMap(([f, text]) => findIdentitySites(f, text, aliases))
  const found = texts.map(([f, text]) => querySites(f, text))
  const [reads, maps, parsers] = (['reads', 'maps', 'parsers'] as const).map(b =>
    found.flatMap(q => q[b]),
  )
  const counts = emptyCounts()
  for (const s of sites) counts[s.kind][s.file] = (counts[s.kind][s.file] ?? 0) + 1
  return { files, sites, counts, reads: reads!, maps: maps!, parsers: parsers! }
}

/** Scan `root` and judge it against its shrink-only baseline. */
export function checkKernelIdentityPrimitives(root: string): IdentityReport {
  const { files, sites, counts, reads, maps, parsers } = scan(root)
  const base = readBaseline(root)
  const pooling = loadLiveShimPooling(root)
  const errors = [reads, maps, parsers].flatMap((r, i) =>
    judgeQuerySites(root, files, r, QUERY_RULES[i]!),
  )
  for (const kind of SITE_KINDS) {
    for (const d of comparePooledCounts(counts[kind], base.pins[kind], pooling)) {
      const label = pooledGroupLabel(d)
      if (d.current < d.baseline) {
        errors.push(
          `${label}: pins.${kind} ${d.baseline} is stale (now ${d.current}); prune with --write-baseline (shrink-only)`,
        )
        continue
      }
      const where = sites
        .filter(s => d.files.includes(s.file) && s.kind === kind)
        .map(s => `${s.file}:${s.line} ${s.detail}`)
      errors.push(
        `${label}: ${d.current} ${kind} site(s) > baseline ${d.baseline}; ${REMEDY[kind]}:\n    ${where.join('\n    ')}`,
      )
    }
  }
  return {
    ok: errors.length === 0,
    scannedFiles: files.length,
    counts,
    sites,
    firstWinsQueryReads: reads,
    lossyQueryMaps: maps,
    localQueryParsers: parsers,
    errors,
  }
}

/**
 * Next pins for one kind: a singleton file only ever lowers to its current count; a non-grown live-shim group is re-keyed
 * onto its members' current counts (group total never rises); a grown group keeps its old pins (reported as grown).
 */
function shrinkPins(
  pins: Record<string, number>,
  counts: Record<string, number>,
  pooling: LiveShimPooling,
): { readonly next: Record<string, number>; readonly grown: string[] } {
  const deltas = comparePooledCounts(counts, pins, pooling).filter(d => d.current > d.baseline)
  const grownFiles = new Set(deltas.flatMap(d => d.files))
  const next: Record<string, number> = {}
  for (const f of [...new Set([...Object.keys(pins), ...Object.keys(counts)])].sort()) {
    const [pin, now] = [pins[f] ?? 0, counts[f] ?? 0]
    const n = !pooling.canonicalOf.has(f) ? Math.min(pin, now) : grownFiles.has(f) ? pin : now
    if (n > 0) next[f] = n
  }
  return { next, grown: deltas.map(pooledGroupLabel) }
}

/** Lower every pin to its current count (drop zeroed files); never raises a pin or a pooled group's total. */
export function shrinkBaseline(root: string): { readonly grown: string[] } {
  const base = readBaseline(root)
  const pooling = loadLiveShimPooling(root)
  const { counts } = scan(root)
  const grown: string[] = []
  const pins = emptyCounts()
  for (const kind of SITE_KINDS) {
    const shrunk = shrinkPins(base.pins[kind], counts[kind], pooling)
    pins[kind] = shrunk.next
    grown.push(...shrunk.grown.map(g => `${g} (${kind})`))
  }
  writeFileSync(join(root, BASELINE_FILE), `${JSON.stringify({ ...base, pins }, null, 2)}\n`)
  return { grown }
}

const total = (c: Record<string, number>): number => Object.values(c).reduce((s, n) => s + n, 0)

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let root = REPO_ROOT
  let json = false
  let write = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') json = true
    else if (a === '--write-baseline') write = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`check-kernel-identity-primitives: unknown argument ${a}\n`)
      return 2
    }
  }
  const t0 = performance.now()
  try {
    if (write) {
      const { grown } = shrinkBaseline(root)
      process.stdout.write(
        `check-kernel-identity-primitives: pruned ${BASELINE_FILE} (shrink-only)\n`,
      )
      if (grown.length > 0)
        process.stderr.write(
          `check-kernel-identity-primitives: NOT pinned (new sites): ${grown.join(', ')}\n`,
        )
      return grown.length > 0 ? 1 : 0
    }
    const report = checkKernelIdentityPrimitives(root)
    const ms = Math.round(performance.now() - t0)
    if (json) process.stdout.write(`${JSON.stringify({ ...report, durationMs: ms })}\n`)
    else if (report.ok)
      process.stdout.write(
        `check-kernel-identity-primitives PASS (${ms}ms): ${report.scannedFiles} kernel files, baselined legacy sites ` +
          SITE_KINDS.map(k => `${k}=${total(report.counts[k])}`).join(' ') +
          ` firstWinsQueryRead=${report.firstWinsQueryReads.length} lossyQueryMap=${report.lossyQueryMaps.length}` +
          ` localQueryParser=${report.localQueryParsers.length}\n`,
      )
    else
      process.stderr.write(
        `check-kernel-identity-primitives FAIL (${ms}ms):\n${report.errors.map(e => `  - ${e}`).join('\n')}\n`,
      )
    return report.ok ? 0 : 1
  } catch (err) {
    process.stderr.write(
      `check-kernel-identity-primitives: FAIL [config] ${(err as Error).message}\n`,
    )
    return 2
  }
}

/** realpath: a symlinked script (fixture repos) must still run main(), never exit 0 as a no-op. */
function isMainModule(argv1: string | undefined): boolean {
  if (argv1 === undefined) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(resolve(argv1))).href
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
}

if (isMainModule(process.argv[1])) process.exit(main())
