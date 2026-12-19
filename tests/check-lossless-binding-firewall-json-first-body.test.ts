/**
 * Rule 12 `json-first-body` of `scripts/check-lossless-binding-firewall.ts` (QA `lossy-duplicate-key`): a kernel body
 * identity keyed json-first (`b.json ?? b.text`, `boundedCanonicalJson(b.json)`) folds a repeated key last-wins. The
 * AST scan flags every planted spelling, ignores files outside `src/server/kernel/`, and passes on the shared
 * `wireBodyIdentity` helper and the three oracles migrated onto it; the real script process fails a planted fixture
 * outside the ratchet and passes its migrated twin.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { scanJsonFirstBody } from '../scripts/lib/lossless-binding-json-first-body.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/oracles/planted-body.ts'
const parse = (rel: string, text: string): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const lines = (rel: string, text: string): number[] =>
  scanJsonFirstBody(rel, parse(rel, text)).map(h => h.line)

const PLANTED = [
  'const a = boundedCanonicalJson(b.json ?? b.text)',
  'const c = b.json || b.text',
  "const d = r['json'] ?? (r.text || null)",
  'const e = boundedCanonicalJson(b.json)',
  'const f = canon.boundedCanonicalJson((x as Body).json!)',
  'const g = r.json ?? r.text ?? null',
  'const h = (t: string) => JSON.stringify(JSON.parse(t))',
  'const i = (t: string) => boundedCanonicalJson(globalThis.JSON.parse(t) as unknown)',
  'const safe = (v: unknown) => { try { return JSON.stringify(v) } catch { return "" } }',
  'const k = (t: string) => safe(JSON.parse(t))',
  'function m(t: string) { const v = JSON.parse(t); return JSON.stringify(v) }',
].join('\n')
const MIGRATED = [
  "import { sameWireBody, wireBodyIdentity } from '../support/wire-body-identity.ts'",
  'const same = (x: unknown, y: unknown) => sameWireBody(wireBodyIdentity(x), wireBodyIdentity(y))',
  'const text = b.text ?? b.json',
  'const key = boundedCanonicalJson(decoded)',
].join('\n')
/** Not a parse -> serialize identity: a shadowing parameter, a non-serializer consumer (unit scan only: rule 9 ratchets
 * the raw `JSON.parse` itself). */
const PARSE_NOT_SERIALIZED = [
  'const v = JSON.parse(raw)',
  'function n(v: unknown) { return JSON.stringify(v) }',
  'const leaves = collectLeaves(JSON.parse(raw))',
].join('\n')

describe('rule 12 json-first-body: AST scan', () => {
  it('flags every planted json-first spelling once per site', () => {
    assert.deepEqual(lines(KERNEL_FILE, PLANTED), [1, 2, 3, 4, 5, 6, 7, 8, 10, 11])
  })
  it('flags the pre-fix JSON.parse -> serialize canonicalBodyText spelling (QA d0fc1d6d8)', () => {
    const lossy = [
      'export const safeSerialize = (val: unknown): string => JSON.stringify(val)',
      'export const canonicalBodyText = (val: string): string => {',
      '  try { return safeSerialize(JSON.parse(val)) } catch { return val }',
      '}',
    ].join('\n')
    assert.deepEqual(lines('src/server/kernel/fact-graph/oracle-fact-adapter.ts', lossy), [3])
  })
  it('passes the wire-first spelling and files outside the kernel tree', () => {
    assert.deepEqual(lines(KERNEL_FILE, MIGRATED), [])
    assert.deepEqual(lines(KERNEL_FILE, PARSE_NOT_SERIALIZED), [])
    assert.deepEqual(lines('src/server/verify/coding-prove/planted-body.ts', PLANTED), [])
  })
  it('passes the shared helper and the three migrated oracles', () => {
    for (const rel of [
      'src/server/kernel/support/wire-body-identity.ts',
      'src/server/kernel/support/wire-text-identity.ts',
      'src/server/kernel/oracles/same-tenant-refused-then-done.ts',
      'src/server/kernel/oracles/app-stated-limits.ts',
      'src/server/kernel/oracles/resource-scoped-rbac.ts',
      'src/server/kernel/fact-graph/oracle-fact-adapter.ts',
    ])
      assert.deepEqual(lines(rel, readFileSync(join(REPO_ROOT, rel), 'utf8')), [], rel)
  })
})

describe('rule 12 json-first-body: real script process', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const fixture = (src: string): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-json-first-'))
    roots.push(root)
    mkdirSync(join(root, dirname(KERNEL_FILE)), { recursive: true })
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(join(root, KERNEL_FILE), `${src}\n`)
    writeFileSync(
      join(root, 'scripts/kernel-manifest.json'),
      JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    )
    writeFileSync(
      join(root, 'scripts/lossless-binding-pending.json'),
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    return root
  }
  const run = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-lossless-binding-firewall.ts'), '--root', root],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
    )

  it('fails a planted json-first body outside the ratchet', () => {
    const r = run(fixture(PLANTED))
    assert.equal(r.status, 1, r.stderr)
    assert.ok(r.stderr.includes(`${KERNEL_FILE}: 10 json-first body identit(ies)`), r.stderr)
    assert.ok(r.stderr.includes('1:json-first-body'), r.stderr)
  })
  it('passes the migrated wire-first twin', () => {
    const r = run(fixture(MIGRATED))
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
  })
})
