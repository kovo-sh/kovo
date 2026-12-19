/**
 * L3 #6 / Pillar 2: ONE wire-protocol codec spine. Outside `src/server/protocol/` and `src/server/core/http/`, code
 * must reach Flight / tRPC / GraphQL semantics through the shared primitives (`isFlightMediaType`, `readFlightRows`,
 * `decodeProtocolRequest` / `decodeProtocolResponse`), never through ad-hoc media-type comparisons, private Flight
 * row-head regexes, raw `/trpc` / `/graphql` substring checks, or direct `protocol/codecs/*` imports.
 *
 * Down-only ratchet: every per-file count may only shrink. A new offender (or a grown count) fails; a shrunk count
 * is reported as a diagnostic so the next change lowers `BASELINE`.
 *
 * One shape is not wire logic and never counts: a run-safety budget registry (`core/budgets/run-safety-budgets-*.ts`)
 * re-exporting `MAX_*` cap constants from the codec leaf that defines them (`export { MAX_X } from '…/codecs/rest.ts'`).
 * The registry must list a kernel-owned cap without importing the `operation-ir.ts` facade, which pulls every codec; the
 * kernel cannot import a non-kernel leaf, so the defining codec leaf is the only acyclic source. Any other import or
 * re-export from `protocol/codecs/` in a registry, and any `MAX_*` re-export outside a registry, still counts.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = join(import.meta.dirname, '..')
const SCAN_DIR = join(ROOT, 'src', 'server')
const SPINE_DIRS = ['src/server/protocol/', 'src/server/core/http/']

type Rule =
  | 'flight_media_compare'
  | 'flight_row_head_regex'
  | 'raw_trpc_graphql_includes'
  | 'codec_import'

const RULES: ReadonlyArray<readonly [Rule, RegExp]> = [
  [
    'flight_media_compare',
    /(?:[!=]==?\s*|(?:startsWith|endsWith|includes)\(\s*)['"`]text\/x-component|['"`]text\/x-component['"`]\s*[!=]==?/g,
  ],
  ['flight_row_head_regex', /\[0-9a-f(?:A-F)?\]\{[01],8\}\)?:/g],
  ['raw_trpc_graphql_includes', /includes\(\s*['"`]\/(?:api\/)?(?:trpc|graphql)/g],
  ['codec_import', /from\s+['"](?:\.{1,2}\/)+(?:[\w.-]+\/)*protocol\/codecs\//g],
]

const BUDGET_REGISTRY_RE = /^src\/server\/core\/budgets\/run-safety-budgets-[\w-]+\.ts$/
const REGISTRY_CAP_REEXPORT_RE =
  /export\s*\{\s*MAX_[A-Z0-9_]+(?:\s*,\s*MAX_[A-Z0-9_]+)*\s*,?\s*\}\s*from\s+['"](?:\.{1,2}\/)+(?:[\w.-]+\/)*protocol\/codecs\//g

/** Occurrences of `rule` in `src` at repo-relative `rel`, minus a budget registry's `MAX_*` cap re-exports. */
function ruleHits(rule: Rule, re: RegExp, rel: string, src: string): number {
  const n = src.match(re)?.length ?? 0
  if (rule !== 'codec_import' || !BUDGET_REGISTRY_RE.test(rel)) return n
  return n - (src.match(REGISTRY_CAP_REEXPORT_RE)?.length ?? 0)
}

/** Frozen down-only baseline (`<rule>:<repo-relative file>` -> occurrences). Never add entries; only lower them. */
const BASELINE: Readonly<Record<string, number>> = Object.freeze({
  'flight_media_compare:src/server/engine/captured-wire-vault.ts': 1,
  'flight_media_compare:src/server/engine/persona-tenant-headers.ts': 1,
  'flight_media_compare:src/server/engine/wire-template-catalog.ts': 1,
  'flight_row_head_regex:src/server/engine/entity-factory-polyglot.ts': 1,
  'raw_trpc_graphql_includes:src/server/kernel/receipts/composite-receipt-7.ts': 1,
})

function listTs(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name)
    if (ent.isDirectory()) listTs(p, out)
    else if (ent.isFile() && ent.name.endsWith('.ts')) out.push(p)
  }
  return out
}

function scanCodecSpine(files: readonly string[]): Map<string, number> {
  const counts = new Map<string, number>()
  for (const abs of files) {
    const rel = relative(ROOT, abs).split('\\').join('/')
    if (SPINE_DIRS.some(d => rel.startsWith(d))) continue
    const src = readFileSync(abs, 'utf8')
    for (const [rule, re] of RULES) {
      const n = ruleHits(rule, re, rel, src)
      if (n > 0) counts.set(`${rule}:${rel}`, n)
    }
  }
  return counts
}

test('codec spine: no new ad-hoc Flight / tRPC / GraphQL wire logic outside protocol/ + core/http/ (down-only)', t => {
  const started = performance.now()
  const counts = scanCodecSpine(listTs(SCAN_DIR))
  const elapsed = performance.now() - started
  const grown = [...counts]
    .filter(([k, n]) => n > (BASELINE[k] ?? 0))
    .map(([k, n]) => `${k} (${BASELINE[k] ?? 0} -> ${n})`)
  assert.deepEqual(
    grown,
    [],
    'route Flight media types through isFlightMediaType, Flight rows through readFlightRows, and transports through decodeProtocolRequest',
  )
  for (const [k, base] of Object.entries(BASELINE)) {
    const now = counts.get(k) ?? 0
    if (now < base) t.diagnostic(`ratchet: lower BASELINE['${k}'] ${base} -> ${now}`)
  }
  checkPerfBudget({
    file: import.meta.filename,
    name: 'codec-spine-scan',
    ms: elapsed,
    budgetMs: 1_000,
  })
})

test('codec spine: the guard rules bite on synthetic offenders and spare the shared primitives', () => {
  const hits = (src: string): Rule[] =>
    RULES.filter(([, re]) => (src.match(re)?.length ?? 0) > 0).map(([r]) => r)
  assert.deepEqual(hits("if (ct === 'text/x-component') return"), ['flight_media_compare'])
  assert.deepEqual(hits("ct.toLowerCase().startsWith('text/x-component')"), [
    'flight_media_compare',
  ])
  assert.deepEqual(hits('const ROW = /^([0-9a-f]{1,8}):/i'), ['flight_row_head_regex'])
  assert.deepEqual(hits("if (path.includes('/trpc/')) kind = 'trpc'"), [
    'raw_trpc_graphql_includes',
  ])
  assert.deepEqual(hits("import { decodeRestRequest } from '../../protocol/codecs/rest.ts'"), [
    'codec_import',
  ])
  assert.deepEqual(
    hits("headers: { Accept: 'text/x-component' }"),
    [],
    'a request header value is not a comparison',
  )
  assert.deepEqual(hits("import { decodeProtocolRequest } from '../protocol/operation-ir.ts'"), [])
  assert.deepEqual(hits('if (isFlightMediaType(res.headers)) return readFlightRows(body)'), [])
})

test('codec spine: only a budget registry MAX_* cap re-export from a codec leaf is exempt', () => {
  const codecImports = (rel: string, src: string): number =>
    RULES.filter(([r]) => r === 'codec_import').reduce(
      (n, [r, re]) => n + ruleHits(r, re, rel, src),
      0,
    )
  const registry = 'src/server/core/budgets/run-safety-budgets-transport.ts'
  const reexport = "export { MAX_JSON_PARSE_CHARS } from '../../protocol/codecs/rest.ts'"
  assert.equal(codecImports(registry, reexport), 0)
  assert.equal(
    codecImports(registry, "export { MAX_A, MAX_B } from '../../protocol/codecs/rest.ts'"),
    0,
  )
  assert.equal(
    codecImports('src/server/engine/x.ts', reexport),
    1,
    'outside a registry it still counts',
  )
  assert.equal(
    codecImports('src/server/core/budgets/turn-gate.ts', reexport),
    1,
    'non-registry budgets file',
  )
  for (const offender of [
    "import { MAX_JSON_PARSE_CHARS } from '../../protocol/codecs/rest.ts'",
    "export { decodeRestRequest } from '../../protocol/codecs/rest.ts'",
    "export { MAX_A, decodeRestRequest } from '../../protocol/codecs/rest.ts'",
    "export * from '../../protocol/codecs/rest.ts'",
    "export type { MAX_A } from '../../protocol/codecs/rest.ts'",
  ])
    assert.equal(codecImports(registry, offender), 1, offender)
  assert.equal(
    codecImports(registry, `${reexport}\nexport * from '../../protocol/codecs/rest.ts'`),
    1,
  )
})
