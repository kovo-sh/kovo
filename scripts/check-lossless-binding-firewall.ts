#!/usr/bin/env node
/**
 * Lossless-binding firewall (QA 0b992cab0, 4th recurrence of the last-wins duplicate-key/header class): proof binding
 * code must read repeated JSON keys, query parameters and header lines off the lossless wire (raw `requestBody` text,
 * ordered query pairs, raw header pairs), never off a last-wins fold. One TS-AST pass (no type checker, no source-text
 * regexes) over the coding-prove host, the proof / composite receipts and the confirmation kernel flags:
 *   1. `request-json-read`     — a read of `requestJson` (property access, string-literal element access or object
 *                                destructuring): `JSON.parse` keeps only the last value of a repeated key. Exempt:
 *                                the wire-first fallback `x.requestBody ?? x.requestJson` (the fold is read only when
 *                                no wire bytes exist) and the reviewed accessors in {@link LOSSLESS_ACCESSORS};
 *   2. `folded-query-entries`  — `Object.fromEntries(...)` over URL search params (`.searchParams`, `new
 *                                URLSearchParams(...)`, their `.entries()` or spread);
 *   3. `single-query-get`      — `.searchParams.get(...)` / `new URLSearchParams(...).get(...)` (first value only);
 *   4. `folded-query-record`   — `Object.entries` / `Object.values` of a `.query` record (the single-value fold), or a
 *                                `queryRecordOf(...)` fold that travels beside a bare `path: <url>.pathname` (no
 *                                lossless raw query rides the path when a key repeats);
 *   5. `folded-header-entries` — `Object.fromEntries(...)` over a header list / `Headers` object (repeated lines, e.g.
 *                                `Set-Cookie`, collapse to the last one);
 *   6. `case-folded-header-map` — writing a lowercased header key into a record or Map, including mapped entry
 *                                 constructors, without accumulating prior values or rejecting duplicate keys;
 *   7. `overwritten-query-param` / `header-line-set` — `.set(k, v)` (or `['set'](k, v)`) on a `URLSearchParams` /
 *                                `Headers` value (a `new` expression, `.searchParams` / `.headers`, or a local typed
 *                                or initialized as one): `set` deletes every earlier pair of the key, so a repeated
 *                                key collapses to one last-wins value (use `append`; QA d4b5d17c7).
 *   8. `single-value-map-read` — a keyed read off a folded single-value wire map (`ex.query[k]`, `ex.requestHeaders[h]`,
 *                                 native-TS-7-checked `Record<string, string>`): `scripts/lib/lossless-binding-keyed-reads.ts`.
 *   9. `raw-json-parse`        — any reference to `JSON.parse` (a call, an alias `const p = JSON.parse; p(b)`, a
 *                                callback `.map(JSON.parse)`, `const { parse } = JSON`, `JSON['parse']`, a const alias
 *                                of `JSON`): it folds a repeated key last-wins. Decode through the reviewed leaves in
 *                                `RAW_JSON_PARSE_EXEMPT`; own shrink-only baseline {@link JSON_PARSE_PENDING_FILE}
 *                                (absent = empty, the strictest baseline).
 *  10. `sorted-query-pairs`   — a `.sort()` / `.toSorted()` whose receiver derives from URL search params (`new
 *                                URLSearchParams(...)`, `.searchParams`, a local of either; through `[...x]`,
 *                                `Array.from(x)`, `.entries()` / `.map(...)` chains, or `URLSearchParams#sort`): sorting
 *                                raw pairs makes `?id=b&id=a` and `?id=a&id=b` one identity key although a first-wins
 *                                server reads another object (QA d3b9c4fcf). Build identity keys from the lossless
 *                                `parseDecodedQueryPlane` (`src/server/core/http/decoded-param-plane.ts`) instead. Own
 *                                shrink-only section `sortedQueryPairs` of {@link JSON_PARSE_PENDING_FILE}.
 *  11. `folded-response-json` — in the confirmation kernel (`src/server/kernel/**`, `src/server/proof-kernel/**`), a
 *                                response-plane JSON read (`view.responseJson(ref)`, a `.resJson` property) whose
 *                                enclosing function never consults the duplicate-key plane (`walkPayload`,
 *                                `repeatsJsonKey`, `resUnwalkable`, `'json_duplicate_key'`): the decode folds a
 *                                repeated key last-wins (QA b5cbada71, 5th recurrence). Own shrink-only section
 *                                `foldedResponseJson` of {@link JSON_PARSE_PENDING_FILE}.
 *  12. `json-first-body`      — in `src/server/kernel/**`, a json-first body identity (`x.json ?? x.text`, or
 *                                `boundedCanonicalJson` over a parsed field) folds a repeated key / number lexeme
 *                                (QA lossy-duplicate-key): `scripts/lib/lossless-binding-json-first-body.ts`. Own
 *                                shrink-only section `jsonFirstBody` of {@link JSON_PARSE_PENDING_FILE}.
 *  13-15. lossy identity keys — in kernel / protocol trees and the kernel-exchange builders (`src/server/verify/**`,
 *                                `src/server/boundary/**`, walked for these rules only), a number-narrowed value stringified without a safe-integer
 *                                check, decoded query pairs re-joined without `encodeURIComponent`, or a regex /
 *                                `JSON.parse` part joined bare beside a delimiter (QA lossy-identity-keys):
 *                                `scripts/lib/lossless-binding-identity-keys.ts`, own shrink-only baseline
 *                                `scripts/lossless-binding-identity-keys-pending.json`.
 * Scope is every `.ts` file under {@link SCAN_DIRS}, the {@link SCAN_FILES}, and every confirmation-kernel file listed in
 * {@link KERNEL_MANIFEST} (fail closed when it is missing), so a new kernel module is scanned by default.
 * Legacy sites live in `scripts/lossless-binding-pending.json`, a per-file shrink-only count ratchet: a file with
 * findings that is not listed, or whose count grew, fails; a listed count that shrank (or a clean / missing / out-of-
 * scope entry) fails until pruned with `--write-pending` (which only ever lowers or removes entries).
 *
 * Usage: node scripts/check-lossless-binding-firewall.ts [--json] [--root <dir>] [--write-pending]
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import {
  comparePooledCounts,
  liveShimGroupFiles,
  loadLiveShimPooling,
  pooledGroupLabel,
  type LiveShimPooling,
} from './lib/path-aliases.ts'
import {
  JSON_FIRST_BODY_DESCRIPTION,
  JSON_FIRST_BODY_SECTION,
} from './lib/lossless-binding-json-first-body.ts'
import { scanSingleValueMapReads } from './lib/lossless-binding-keyed-reads.ts'
import {
  IDENTITY_KEY_ADAPTER_DIRS,
  LOSSY_IDENTITY_KEYS_DESCRIPTION,
  LOSSY_IDENTITY_KEYS_PENDING_FILE,
  scanLossyIdentityKeys,
} from './lib/lossless-binding-identity-keys.ts'
import { declaredFunctionNames, type LossyFinding } from './lib/lossless-binding-ast.ts'
import {
  LOSSLESS_BINDING_SCAN_MODULE_URL,
  parseTs,
  scanBindingSource,
} from './lib/lossless-binding-scanners.ts'
import { perFileFindingsCache } from './lib/static-check-file-cache.mts'

export type { LossyFinding, LossyRule } from './lib/lossless-binding-ast.ts'
export {
  scanFoldedResponseJson,
  scanLossyBindingReads,
  scanRawJsonParse,
} from './lib/lossless-binding-scanners.ts'

export const PENDING_FILE = 'scripts/lossless-binding-pending.json'
export const JSON_PARSE_PENDING_FILE = 'scripts/lossless-binding-firewall-pending.json'
export const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'
/** Scanned trees (every `.ts` file below them) and single files, repo-relative. */
export const SCAN_DIRS: readonly string[] = ['src/server/verify/coding-prove', 'src/server/kernel']
export const SCAN_FILES: readonly string[] = [
  'src/server/proof-receipt.ts',
  'src/server/composite-receipt.ts',
]
/**
 * Reviewed lossless accessors per file: each reads the host-encoded `requestJson` only when the raw wire text has no
 * lossless JSON reading (no wire bytes, or WebSocket frames the host encoded). A listed function that no longer
 * exists fails (prune it here).
 */
export const LOSSLESS_ACCESSORS: Readonly<Record<string, readonly string[]>> = {
  'src/server/verify/coding-prove/prove-csrf-request-view.ts': ['requestBodyViewOf'],
}
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export interface FirewallReport {
  readonly ok: boolean
  readonly scannedFiles: number
  /** Rules 1-8 findings. */
  readonly findings: readonly LossyFinding[]
  /** Per-file finding counts (rules 1-8) of every file with findings. */
  readonly counts: Record<string, number>
  /** Rule-9 `raw-json-parse` findings, ratcheted apart from rules 1-8 by {@link JSON_PARSE_PENDING_FILE}. */
  readonly rawJsonParse: readonly LossyFinding[]
  /** Per-file rule-9 counts. */
  readonly rawJsonParseCounts: Record<string, number>
  /** Rule-10 `sorted-query-pairs` findings, ratcheted by the `sortedQueryPairs` section of the rule-9 file. */
  readonly sortedQueryPairs: readonly LossyFinding[]
  /** Per-file rule-10 counts. */
  readonly sortedQueryPairsCounts: Record<string, number>
  /** Rule-11 `folded-response-json` findings, ratcheted by the `foldedResponseJson` section of the rule-9 file. */
  readonly foldedResponseJson: readonly LossyFinding[]
  /** Rule-12 `json-first-body` findings, ratcheted by the `jsonFirstBody` section of the rule-9 file. */
  readonly jsonFirstBody: readonly LossyFinding[]
  /** Rules 13-15 lossy identity keys, ratcheted by their own shrink-only `LOSSY_IDENTITY_KEYS_PENDING_FILE`. */
  readonly lossyIdentityKeys: readonly LossyFinding[]
  readonly errors: readonly string[]
}

function walkTs(rootDir: string, dir: string, out: string[]): void {
  const abs = join(rootDir, dir)
  if (!existsSync(abs)) return
  for (const entry of readdirSync(abs).sort()) {
    const rel = `${dir}/${entry}`
    if (statSync(join(rootDir, rel)).isDirectory()) walkTs(rootDir, rel, out)
    else if (entry.endsWith('.ts') && !entry.endsWith('.d.ts')) out.push(rel)
  }
}

/** Confirmation-kernel files of `scripts/kernel-manifest.json` (fails closed when missing or malformed). */
function kernelManifestFiles(rootDir: string): string[] {
  const path = join(rootDir, KERNEL_MANIFEST)
  if (!existsSync(path))
    throw new Error(`${KERNEL_MANIFEST}: missing (the kernel scan scope fails closed)`)
  const files = (JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }).files
  if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
    throw new Error(`${KERNEL_MANIFEST}: expected { files: string[] }`)
  return files.filter(f => f.endsWith('.ts') && !f.endsWith('.d.ts'))
}

/** Every scanned repo-relative `.ts` file under `rootDir`, sorted. */
export function scannedFiles(rootDir: string): string[] {
  const out: string[] = []
  for (const dir of SCAN_DIRS) walkTs(rootDir, dir, out)
  for (const f of [...SCAN_FILES, ...kernelManifestFiles(rootDir)])
    if (existsSync(join(rootDir, f))) out.push(f)
  return [...new Set(out)].sort()
}

const RAW_JSON_PARSE_DESCRIPTION =
  'Shrink-only per-file ratchet of raw JSON.parse references (rule 9 raw-json-parse, C79-W0D1): JSON.parse folds a ' +
  'repeated key last-wins. Counts may only fall: decode through src/server/kernel/support/json-leaves.ts and prune ' +
  'with --write-pending.'

const SORTED_QUERY_PAIRS_SECTION = 'sortedQueryPairs'
const SORTED_QUERY_PAIRS_DESCRIPTION =
  'Shrink-only per-file ratchet of sorted raw URL search-param pairs (rule 10 sorted-query-pairs, QA d3b9c4fcf): ' +
  'sorting raw pairs folds a repeated key into one identity. Build identity keys from parseDecodedQueryPlane ' +
  '(src/server/core/http/decoded-param-plane.ts) and prune with --write-pending.'

const FOLDED_RESPONSE_JSON_SECTION = 'foldedResponseJson'
const FOLDED_RESPONSE_JSON_DESCRIPTION =
  'Shrink-only per-file ratchet of kernel response-plane JSON reads that never consult the duplicate-key plane ' +
  '(rule 11 folded-response-json, QA b5cbada71): a repeated key folds last-wins. Check view.walkPayload(ref, ' +
  "'response', ...) for a contradiction (or repeatsJsonKey on the raw text) first and prune with --write-pending."

interface PendingFile {
  readonly version: 1
  readonly description: string
  readonly pending: Record<string, number>
}
/** A baseline file, or one named section (`{ description, pending }`) of it. */
interface PendingSource {
  readonly rel: string
  readonly section: string | null
  readonly description: string
}

/** `absent: 'empty'` reads a missing baseline (or section) as `{}` (the strictest ratchet: every finding fails). */
function loadPending(rootDir: string, src: PendingSource, absent: 'throw' | 'empty'): PendingFile {
  const { rel, section } = src
  const path = join(rootDir, rel)
  const empty: PendingFile = { version: 1, description: src.description, pending: {} }
  if (!existsSync(path) && absent === 'empty') return empty
  if (!existsSync(path)) throw new Error(`${rel}: missing (the pending ratchet fails closed)`)
  const top = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  if (section !== null && top[section] === undefined && absent === 'empty') return empty
  const raw = (
    section === null ? top : { version: 1, ...(top[section] as object) }
  ) as Partial<PendingFile>
  const counts = raw.pending
  const valid =
    raw.version === 1 &&
    typeof raw.description === 'string' &&
    counts !== null &&
    typeof counts === 'object' &&
    !Array.isArray(counts) &&
    Object.values(counts).every(n => Number.isInteger(n) && n > 0)
  if (!valid)
    throw new Error(
      `${rel}${section === null ? '' : ` (section ${section})`}: expected { version: 1, description, pending: ` +
        '{ "<file>": <positive count> } }',
    )
  return { version: 1, description: raw.description!, pending: counts! }
}

export interface FirewallOptions {
  readonly rootDir?: string
  readonly writePending?: boolean
}

const fileCache = perFileFindingsCache(LOSSLESS_BINDING_SCAN_MODULE_URL)

export function runLosslessBindingFirewall(opts: FirewallOptions = {}): FirewallReport {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const files = scannedFiles(rootDir)
  const scanned = new Set(files)
  const pendingFile = loadPending(
    rootDir,
    { rel: PENDING_FILE, section: null, description: '' },
    'throw',
  )
  const errors: string[] = []
  const findings: LossyFinding[] = []
  const counts: Record<string, number> = {}
  // Conserved mass: a validated live-shim split (`liveShimUntil`) is one pooled group (pending counts, accessors,
  // accessor declarations); every other file keeps the exact per-file ratchet.
  const pooling = loadLiveShimPooling(rootDir)
  const groupOf = (rel: string) => liveShimGroupFiles(rel, pooling)
  const declaredOf = new Map<string, Set<string>>()
  const declared = (rel: string): Set<string> => {
    let names = declaredOf.get(rel)
    if (names === undefined) {
      const abs = join(rootDir, rel)
      names = declaredFunctionNames(parseTs(rel, existsSync(abs) ? readFileSync(abs, 'utf8') : ''))
      declaredOf.set(rel, names)
    }
    return names
  }
  for (const [rel, fns] of Object.entries(LOSSLESS_ACCESSORS)) {
    if (!scanned.has(rel) && !groupOf(rel).some(f => scanned.has(f))) continue
    for (const fn of fns)
      if (!groupOf(rel).some(f => declared(f).has(fn)))
        errors.push(`LOSSLESS_ACCESSORS: '${rel}' no longer declares '${fn}' (prune it)`)
  }
  const scans = files.map(rel => {
    const accessors = groupOf(rel).flatMap(f => LOSSLESS_ACCESSORS[f] ?? [])
    const text = readFileSync(join(rootDir, rel), 'utf8')
    const scanId = `lossless-binding\0${JSON.stringify(accessors)}`
    return fileCache.findings(scanId, rel, text, (r, t) => scanBindingSource(r, t, accessors))
  })
  findings.push(...scans.flatMap(s => s.lossy))
  const keyedReads = new Map(files.map((rel, i) => [rel, scans[i]!.keyedReads]))
  for (const f of scanSingleValueMapReads(rootDir, keyedReads))
    findings.push({ ...f, rule: 'single-value-map-read' })
  for (const f of findings) counts[f.file] = (counts[f.file] ?? 0) + 1
  const rawJsonParse = scans.flatMap(s => s.rawJsonParse)
  const rawJsonParseCounts: Record<string, number> = {}
  for (const f of rawJsonParse) rawJsonParseCounts[f.file] = (rawJsonParseCounts[f.file] ?? 0) + 1
  const sortedQueryPairs = scans.flatMap(s => s.sortedQueryPairs)
  const sortedQueryPairsCounts: Record<string, number> = {}
  for (const f of sortedQueryPairs)
    sortedQueryPairsCounts[f.file] = (sortedQueryPairsCounts[f.file] ?? 0) + 1
  const foldedResponseJson = scans.flatMap(s => s.foldedResponseJson)
  const foldedResponseJsonCounts: Record<string, number> = {}
  for (const f of foldedResponseJson)
    foldedResponseJsonCounts[f.file] = (foldedResponseJsonCounts[f.file] ?? 0) + 1
  const jsonFirstBody = scans.flatMap(s => s.jsonFirstBody)
  const jsonFirstBodyCounts: Record<string, number> = {}
  for (const f of jsonFirstBody)
    jsonFirstBodyCounts[f.file] = (jsonFirstBodyCounts[f.file] ?? 0) + 1
  // Rules 13-15 also walk the kernel-exchange builders (verify/**, boundary/**) outside the rule 1-12 scope.
  const adapterFiles: string[] = []
  for (const dir of IDENTITY_KEY_ADAPTER_DIRS) walkTs(rootDir, dir, adapterFiles)
  const identityOnly = [...new Set(adapterFiles)].filter(rel => !scanned.has(rel))
  const lossyIdentityKeys = [
    ...scans.flatMap(s => s.identityKeys),
    ...identityOnly.flatMap(rel =>
      fileCache.findings(
        'lossy-identity-keys',
        rel,
        readFileSync(join(rootDir, rel), 'utf8'),
        (r, t) => scanLossyIdentityKeys(r, parseTs(r, t)),
      ),
    ),
  ]
  const identityKeyCounts: Record<string, number> = {}
  for (const f of lossyIdentityKeys)
    identityKeyCounts[f.file] = (identityKeyCounts[f.file] ?? 0) + 1
  for (const rel of Object.keys(LOSSLESS_ACCESSORS))
    if (!scanned.has(rel) && existsSync(join(rootDir, rel)) && !pooling.canonicalOf.has(rel))
      errors.push(`LOSSLESS_ACCESSORS: '${rel}' is outside the scanned scope (drop it)`)
  const ratchet = { rootDir, scanned, pooling, writePending: opts.writePending === true }
  const jsonParseSource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: null,
    description: RAW_JSON_PARSE_DESCRIPTION,
  }
  const sortedQuerySource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: SORTED_QUERY_PAIRS_SECTION,
    description: SORTED_QUERY_PAIRS_DESCRIPTION,
  }
  const foldedResponseSource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: FOLDED_RESPONSE_JSON_SECTION,
    description: FOLDED_RESPONSE_JSON_DESCRIPTION,
  }
  const jsonFirstBodySource: PendingSource = {
    rel: JSON_PARSE_PENDING_FILE,
    section: JSON_FIRST_BODY_SECTION,
    description: JSON_FIRST_BODY_DESCRIPTION,
  }
  const identityKeySource: PendingSource = {
    rel: LOSSY_IDENTITY_KEYS_PENDING_FILE,
    section: null,
    description: LOSSY_IDENTITY_KEYS_DESCRIPTION,
  }
  errors.push(
    ...ratchetErrors(ratchet, {
      rel: PENDING_FILE,
      section: null,
      file: pendingFile,
      counts,
      findings,
      outside: 'lossy last-wins binding read(s)',
      grew: 'lossy binding reads',
      fix: 'read the lossless wire',
    }),
    ...ratchetErrors(ratchet, {
      ...jsonParseSource,
      file: loadPending(rootDir, jsonParseSource, 'empty'),
      counts: rawJsonParseCounts,
      findings: rawJsonParse,
      outside: 'raw JSON.parse reference(s)',
      grew: 'raw JSON.parse references',
      fix: 'decode via src/server/kernel/support/json-leaves.ts',
    }),
    ...ratchetErrors(ratchet, {
      ...sortedQuerySource,
      file: loadPending(rootDir, sortedQuerySource, 'empty'),
      counts: sortedQueryPairsCounts,
      findings: sortedQueryPairs,
      outside: 'sorted raw query pair identity key(s)',
      grew: 'sorted raw query pairs',
      fix: 'key off parseDecodedQueryPlane',
    }),
    ...ratchetErrors(ratchet, {
      ...foldedResponseSource,
      file: loadPending(rootDir, foldedResponseSource, 'empty'),
      counts: foldedResponseJsonCounts,
      findings: foldedResponseJson,
      outside: 'unguarded response-plane JSON fold(s)',
      grew: 'unguarded response-plane JSON folds',
      fix: 'consult the duplicate-key plane (view.walkPayload)',
    }),
    ...ratchetErrors(ratchet, {
      ...jsonFirstBodySource,
      file: loadPending(rootDir, jsonFirstBodySource, 'empty'),
      counts: jsonFirstBodyCounts,
      findings: jsonFirstBody,
      outside: 'json-first body identit(ies)',
      grew: 'json-first body identities',
      fix: 'key the body through wireBodyIdentity',
    }),
    ...ratchetErrors(
      { ...ratchet, scanned: new Set([...files, ...identityOnly]) },
      {
        ...identityKeySource,
        file: loadPending(rootDir, identityKeySource, 'empty'),
        counts: identityKeyCounts,
        findings: lossyIdentityKeys,
        outside: 'lossy identity key(s)',
        grew: 'lossy identity keys',
        fix: 'read wire spellings; encode or escape every joined part',
      },
    ),
  )
  return {
    ok: errors.length === 0,
    scannedFiles: files.length,
    findings,
    counts,
    rawJsonParse,
    rawJsonParseCounts,
    sortedQueryPairs,
    sortedQueryPairsCounts,
    foldedResponseJson,
    jsonFirstBody,
    lossyIdentityKeys,
    errors,
  }
}

interface RatchetScope {
  readonly rootDir: string
  readonly scanned: ReadonlySet<string>
  readonly pooling: LiveShimPooling
  readonly writePending: boolean
}

/** One shrink-only per-file baseline: what it counts, and the message parts of its failures. */
interface RatchetBaseline {
  readonly rel: string
  /** A named section of `rel` (`null`: the file's top-level `pending`). */
  readonly section: string | null
  readonly file: PendingFile
  readonly counts: Readonly<Record<string, number>>
  readonly findings: readonly LossyFinding[]
  readonly outside: string
  readonly grew: string
  readonly fix: string
}

/** The shared shrink-only ratchet of every firewall baseline (`--write-pending` only lowers or removes entries). */
function ratchetErrors(scope: RatchetScope, b: RatchetBaseline): string[] {
  const { rootDir, scanned, pooling } = scope
  const { counts, findings } = b
  const pendingRel = b.section === null ? b.rel : `${b.rel}#${b.section}`
  const errors: string[] = []
  const pending = { ...b.file.pending }
  const keys = Object.keys(pending)
  if (keys.some((k, i) => i > 0 && keys[i - 1]! >= k))
    errors.push(`${pendingRel}: entries must be sorted and unique`)
  if (scope.writePending) {
    const next: Record<string, number> = {}
    for (const k of keys) {
      const now = Math.min(pending[k]!, counts[k] ?? 0)
      if (now > 0) next[k] = now
    }
    // A non-grown pooled group is re-keyed onto its members' current counts (its total never rises).
    for (const members of pooling.members.values()) {
      const sum = (t: Readonly<Record<string, number>>) =>
        members.reduce((a, f) => a + (t[f] ?? 0), 0)
      if (sum(pending) === 0 || sum(counts) > sum(pending)) continue
      for (const f of members) delete next[f]
      for (const f of members) if ((counts[f] ?? 0) > 0) next[f] = counts[f]!
    }
    const sorted = Object.fromEntries(Object.entries(next).sort(([a], [b]) => (a < b ? -1 : 1)))
    // Sections share one file: re-read it so a write keeps every other section (an empty section is dropped).
    const path = join(rootDir, b.rel)
    const top = existsSync(path)
      ? (JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>)
      : { version: 1, description: RAW_JSON_PARSE_DESCRIPTION, pending: {} }
    const section = { description: b.file.description, pending: sorted }
    const body =
      b.section === null
        ? { ...top, version: 1, ...section }
        : Object.keys(sorted).length > 0
          ? { ...top, [b.section]: section }
          : Object.fromEntries(Object.entries(top).filter(([k]) => k !== b.section))
    writeFileSync(path, `${JSON.stringify(body, null, 2)}\n`)
    for (const k of Object.keys(pending)) delete pending[k]
    Object.assign(pending, sorted)
  }
  const linesOf = (group: readonly string[]) =>
    findings
      .filter(f => group.includes(f.file))
      .map(f => `${group.length > 1 ? `${f.file}:` : ''}${f.line}:${f.rule}`)
      .join(', ')
  for (const d of comparePooledCounts(counts, pending, pooling)) {
    const rel = pooledGroupLabel(d)
    if (d.current > d.baseline && d.files.every(f => pending[f] === undefined))
      errors.push(
        `${rel}: ${d.current} ${b.outside} in a file outside the ratchet [${linesOf(d.files)}]`,
      )
    else if (d.current > d.baseline)
      errors.push(
        `${rel}: ${b.grew} grew ${d.baseline} -> ${d.current} (${b.fix}) [${linesOf(d.files)}]`,
      )
    else if (d.pooled || scanned.has(d.key))
      errors.push(
        `${pendingRel}: '${rel}' shrank ${d.baseline} -> ${d.current}; ratchet it (--write-pending)`,
      )
  }
  for (const rel of Object.keys(pending))
    if (!scanned.has(rel) && !pooling.canonicalOf.has(rel))
      errors.push(`${pendingRel}: '${rel}' is not a scanned file (prune it: --write-pending)`)
  return errors
}

function printHuman(r: FirewallReport): void {
  const debt = Object.values(r.counts).reduce((a, b) => a + b, 0)
  const files = Object.keys(r.counts).length
  const parses = Object.values(r.rawJsonParseCounts).reduce((a, b) => a + b, 0)
  if (r.ok) {
    console.log(
      `check-lossless-binding-firewall: OK (${r.scannedFiles} files scanned; ${debt} legacy lossy reads in ` +
        `${files} pending files; ${parses} legacy raw JSON.parse references in ` +
        `${Object.keys(r.rawJsonParseCounts).length} files; ${r.sortedQueryPairs.length} legacy sorted raw query ` +
        `pairs in ${Object.keys(r.sortedQueryPairsCounts).length} files)`,
    )
    return
  }
  for (const e of r.errors) console.error(`FAIL ${e}`)
  console.error(`check-lossless-binding-firewall: FAIL (${r.errors.length} errors)`)
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const opts: { rootDir?: string; writePending?: boolean } = {}
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--json') json = true
    else if (a === '--write-pending') opts.writePending = true
    else if (a === '--root' && argv[i + 1] !== undefined) opts.rootDir = argv[++i]!
    else {
      console.error(
        'Usage: node scripts/check-lossless-binding-firewall.ts [--json] [--root <dir>] [--write-pending]',
      )
      return 2
    }
  }
  try {
    const report = runLosslessBindingFirewall(opts)
    if (json) console.log(JSON.stringify(report, null, 2))
    else printHuman(report)
    return report.ok ? 0 : 1
  } catch (err) {
    console.error(
      `check-lossless-binding-firewall: ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main()
