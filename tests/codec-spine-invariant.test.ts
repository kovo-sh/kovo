/**
 * L3 #6 / Pillar 2: ONE wire-protocol codec spine. Outside `src/server/protocol/` and `src/server/core/http/`, code
 * must reach Flight / tRPC / GraphQL semantics through the shared primitives (`isFlightMediaType`, `readFlightRows`,
 * `decodeProtocolRequest` / `decodeProtocolResponse`), never through ad-hoc media-type comparisons, private Flight
 * row-head regexes, raw `/trpc` / `/graphql` substring checks, or direct `protocol/codecs/*` imports.
 *
 * Down-only ratchet: every per-file count may only shrink. A new offender (or a grown count) fails; a shrunk count
 * is reported as a diagnostic so the next change lowers `BASELINE`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'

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

/** Frozen down-only baseline (`<rule>:<repo-relative file>` -> occurrences). Never add entries; only lower them. */
const BASELINE: Readonly<Record<string, number>> = Object.freeze({
  'flight_media_compare:src/server/app/kovo-scan-next-action-harvest.ts': 1,
  'flight_media_compare:src/server/engine/captured-wire-vault.ts': 1,
  'flight_media_compare:src/server/engine/persona-tenant-headers.ts': 1,
  'flight_media_compare:src/server/engine/wire-template-catalog.ts': 1,
  'flight_media_compare:src/server/kernel/wire-leaves.ts': 1,
  'flight_media_compare:src/server/verify/compiler/trace-witness-readback-family.ts': 1,
  'flight_media_compare:src/server/verify/compiler/trace-witness-seed-slots.ts': 2,
  'flight_row_head_regex:src/server/engine/entity-factory-polyglot.ts': 1,
  'flight_row_head_regex:src/server/kernel/wire-leaves.ts': 2,
  'flight_row_head_regex:src/server/verify/adjudicator/v11-claim-adjudicator.ts': 1,
  'flight_row_head_regex:src/server/verify/inline/rsc-flight-projection.ts': 1,
  'raw_trpc_graphql_includes:src/server/composite-receipt.ts': 1,
  'codec_import:src/server/boundary/auth/session-expiry.ts': 3,
  'codec_import:src/server/experiments/coding-swarm-accelerated/surface-seeder.ts': 1,
  'codec_import:src/server/verify/compiler/trace-witness-outcome-classify.ts': 1,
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
      const n = src.match(re)?.length ?? 0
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
  assert.ok(elapsed < 1_000, `scan stays fast (${elapsed.toFixed(0)}ms)`)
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
