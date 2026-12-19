/**
 * Real-process tests for scripts/codemods/fix-exact-optional-properties.mts: every case spawns the actual CLI against a
 * tiny fixture repo (own tsconfig with exactOptionalPropertyTypes) under the OS temp dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '../scripts/codemods/fix-exact-optional-properties.mts')
const TSCONFIG = JSON.stringify({
  compilerOptions: {
    target: 'ES2022',
    module: 'ESNext',
    moduleResolution: 'bundler',
    lib: ['ES2022'],
    types: [],
    strict: true,
    exactOptionalPropertyTypes: true,
    noEmit: true,
  },
})

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-codemod-eopt-'))
  roots.push(root)
  writeFileSync(join(root, 'tsconfig.json'), TSCONFIG)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

interface Report {
  file: string
  status: string
  targetBefore: number
  targetAfter: number
  sites: Array<{ kind: string; property: string | null; reason?: string }>
}

function run(
  root: string,
  args: readonly string[],
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(
    process.execPath,
    [SCRIPT, '--root', root, '--config', 'tsconfig.json', ...args],
    {
      encoding: 'utf8',
    },
  )
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

function runJson(
  root: string,
  args: readonly string[],
): { status: number | null; reports: Report[] } {
  const res = run(root, ['--json', ...args])
  assert.equal(res.stderr, '', res.stderr)
  return { status: res.status, reports: (JSON.parse(res.stdout) as { reports: Report[] }).reports }
}

const PRELUDE = 'declare function take(o: { a?: string; b?: number }): void\n'

describe('fix-exact-optional-properties codemod (real process)', () => {
  it('rewrites an identifier value and a shorthand into conditional spreads, clearing the diagnostic', () => {
    const src = `${PRELUDE}export function f(x: string | undefined, b: number | undefined) {\n  take({ a: x, b })\n}\n`
    const root = fixture({ 'fx/a.ts': src })
    const res = runJson(root, ['--write', '--files', 'fx/a.ts'])
    assert.equal(res.status, 0)
    const text = readFileSync(join(root, 'fx/a.ts'), 'utf8')
    assert.ok(
      text.includes(
        'take({ ...(x !== undefined ? { a: x } : {}), ...(b !== undefined ? { b } : {}) })',
      ),
      text,
    )
    assert.deepEqual(
      res.reports.map(r => [r.status, r.targetBefore, r.targetAfter]),
      [['rewritten', 1, 0]],
    )
    // Idempotent: a second run finds nothing left to fix.
    const again = runJson(root, ['--write', '--files', 'fx/a.ts'])
    assert.deepEqual(
      again.reports.map(r => [r.status, r.targetBefore]),
      [['unchanged', 0]],
    )
  })

  it('skips side-effectful calls and accessor reads instead of evaluating them twice', () => {
    const src =
      `${PRELUDE}declare function compute(): string | undefined\n` +
      'class Box { get v(): string | undefined { return undefined } }\n' +
      'export function f(box: Box) {\n  take({ a: compute() })\n  take({ a: box.v })\n}\n'
    const root = fixture({ 'fx/a.ts': src })
    const res = runJson(root, ['--write', '--files', 'fx/a.ts'])
    assert.equal(res.status, 0)
    assert.equal(readFileSync(join(root, 'fx/a.ts'), 'utf8'), src)
    const [report] = res.reports
    assert.equal(report?.status, 'unchanged')
    assert.deepEqual(
      report?.sites.map(s => [s.kind, s.property, s.reason]),
      [
        ['skipped', 'a', 'impure_value'],
        ['skipped', 'a', 'impure_value'],
      ],
    )
  })

  it('guards a `c ? ref : undefined` value, rewrites returns, and leaves undefined-accepting / required targets alone', () => {
    const src =
      'type R = { ok: true } | { ok: false; reason?: string }\n' +
      'type Loose = { a?: string | undefined; b: string | undefined; c?: string }\n' +
      'declare function loose(o: Loose): void\n' +
      'export function f(p: { on: boolean; v?: string }, why: string | undefined): R {\n' +
      '  loose({ a: p.v, b: p.v, c: p.on ? p.v : undefined })\n' +
      '  return { ok: false, reason: why }\n}\n'
    const root = fixture({ 'fx/a.ts': src })
    const res = runJson(root, ['--write', '--files', 'fx/a.ts'])
    assert.equal(res.status, 0)
    const text = readFileSync(join(root, 'fx/a.ts'), 'utf8')
    assert.ok(
      text.includes('loose({ a: p.v, b: p.v, ...(p.on && p.v !== undefined ? { c: p.v } : {}) })'),
      text,
    )
    assert.ok(
      text.includes('return { ok: false, ...(why !== undefined ? { reason: why } : {}) }'),
      text,
    )
    assert.deepEqual(
      res.reports.map(r => [r.status, r.targetBefore, r.targetAfter]),
      [['rewritten', 2, 0]],
    )
  })

  it('never emits a non-null assertion, `as any`, or a falsy `??` fold', () => {
    const src =
      `${PRELUDE}export function f(o: { s?: string; n?: number }, x: string | undefined) {\n` +
      '  take({ a: o.s, b: o.n })\n  take({ a: x })\n}\n'
    const root = fixture({ 'fx/a.ts': src })
    assert.equal(runJson(root, ['--write', '--files', 'fx/a.ts']).status, 0)
    const text = readFileSync(join(root, 'fx/a.ts'), 'utf8')
    assert.notEqual(text, src)
    assert.doesNotMatch(text, /![^=]/)
    assert.doesNotMatch(text, /\bas any\b/)
    assert.doesNotMatch(text, /\?\?\s*(?:''|""|0|false)/)
  })

  it('--dry-run reports the plan, leaves files untouched, and exits 0', () => {
    const src = `${PRELUDE}export function f(x: string | undefined) {\n  take({ a: x })\n}\n`
    const root = fixture({ 'fx/a.ts': src })
    const res = run(root, ['--dry-run', '--files', 'fx/a.ts'])
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /fx\/a\.ts:3 \.a rewritten/)
    assert.match(res.stdout, /would rewrite 1 file\(s\)/)
    assert.equal(readFileSync(join(root, 'fx/a.ts'), 'utf8'), src)
  })

  it('refuses kernel-manifest files unless --allow-kernel is passed', () => {
    const src = `${PRELUDE}export function f(x: string | undefined) {\n  take({ a: x })\n}\n`
    const manifest = JSON.stringify({ version: 1, files: ['fx/k.ts'] })
    const root = fixture({ 'fx/k.ts': src, 'scripts/kernel-manifest.json': manifest })
    const refused = run(root, ['--write', '--files', 'fx/k.ts'])
    assert.equal(refused.status, 2)
    assert.match(
      refused.stderr,
      /refusing kernel-manifest file\(s\) without --allow-kernel: fx\/k\.ts/,
    )
    assert.equal(readFileSync(join(root, 'fx/k.ts'), 'utf8'), src)
    const allowed = run(root, ['--write', '--allow-kernel', '--files', 'fx/k.ts'])
    assert.equal(allowed.status, 0, allowed.stderr)
    assert.notEqual(readFileSync(join(root, 'fx/k.ts'), 'utf8'), src)
  })

  it('fails closed on usage errors', () => {
    const root = fixture({ 'fx/a.ts': 'export {}\n' })
    assert.equal(run(root, ['--dry-run']).status, 2)
    const both = run(root, ['--dry-run', '--write', '--files', 'fx/a.ts'])
    assert.equal(both.status, 2)
    assert.match(both.stderr, /mutually exclusive/)
    const missing = run(root, ['--files', 'fx/missing.ts'])
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /no such file/)
  })
})
