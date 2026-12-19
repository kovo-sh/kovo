/**
 * Rules 13-15 of `scripts/check-lossless-binding-firewall.ts` (QA lossy-identity-keys): planted negative controls.
 * The AST scan flags a parsed-number identity set (`ids.add(String(n))` under `typeof n === 'number'`), a decoded
 * query pair re-joined as `${k}=${v}`, and a regex capture joined bare beside a delimiter; it accepts the migrated
 * twins (safe-integer check, `encodeURIComponent` pairs, an escaped part), scans the kernel-exchange builders
 * (`verify/**`, `boundary/**`, §4), ignores files outside those trees, and passes the three real sites migrated onto lossless keys. The real script process fails a
 * planted fixture outside its ratchet, holds a baselined one, and passes the migrated twin.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  LOSSY_IDENTITY_KEYS_PENDING_FILE,
  scanLossyIdentityKeys,
} from '../scripts/lib/lossless-binding-identity-keys.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KERNEL_FILE = 'src/server/kernel/support/planted-keys.ts'
const parse = (rel: string, text: string): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const hits = (rel: string, text: string): string[] =>
  scanLossyIdentityKeys(rel, parse(rel, text)).map(h => `${h.line}:${h.rule}`)

const PLANTED = [
  'export function walk(n: unknown, ids: Set<string>): void {',
  "  if (typeof n === 'string' || typeof n === 'number') ids.add(String(n))",
  "  if (typeof n === 'number') ids.add(`${n}`)",
  '}',
  'export const target = (url: URL): string =>',
  '  [...url.searchParams.entries()].map(([k, v]) => `${k}=${v}`).join("&")',
  'export function event(text: string): string | null {',
  '  const m = /^42(\\/[^,]*),(.*)$/.exec(text)',
  '  return m ? `msg:${m[1]}:${m[2]}` : null',
  '}',
].join('\n')

const MIGRATED = [
  'export function walk(n: unknown, ids: Set<string>, inexact: number[]): void {',
  "  if (typeof n === 'string') ids.add(n)",
  "  else if (typeof n === 'number') {",
  '    ids.add(String(n))',
  '    if (!Number.isSafeInteger(n)) inexact.push(n)',
  '  }',
  '}',
  'export const target = (url: URL): string =>',
  '  [...url.searchParams.entries()].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&")',
  'export const esc = (s: string): string => s.replaceAll("\\\\", "\\\\\\\\").replaceAll(":", "\\\\:")',
  'export function event(text: string): string | null {',
  '  const m = /^42(\\/[^,]*),(.*)$/.exec(text)',
  '  return m ? `msg:${esc(m[1] ?? "")}:${m[2]}` : null',
  '}',
].join('\n')

describe('rules 13-15 lossy identity keys: AST scan', () => {
  it('flags every planted lossy identity key', () => {
    assert.deepEqual(hits(KERNEL_FILE, PLANTED), [
      '2:parsed-number-identity',
      '3:parsed-number-identity',
      '6:unencoded-query-rejoin',
      '9:unescaped-decoded-join',
    ])
  })

  it('accepts the migrated twins', () => {
    assert.deepEqual(hits(KERNEL_FILE, MIGRATED), [])
  })

  it('a number stringified for display (no identity sink) and a non-query `${k}=${v}` stay out of scope', () => {
    const text = [
      "export const show = (n: unknown): string => (typeof n === 'number' ? String(n) : '')",
      'export const line = (k: string, v: string): string => `${k}=${v}`',
    ].join('\n')
    assert.deepEqual(hits(KERNEL_FILE, text), [])
  })

  it('scans the protocol codecs, ignores files outside the kernel / protocol trees', () => {
    assert.equal(hits('src/server/protocol/codecs/planted.ts', PLANTED).length, 4)
    assert.deepEqual(hits('src/server/engine/planted.ts', PLANTED), [])
  })

  it('scans the kernel-exchange builders (verify/**, boundary/**) too (§4)', () => {
    assert.equal(hits('src/server/verify/inline/planted.ts', PLANTED).length, 4)
    assert.equal(hits('src/server/boundary/browser/planted.ts', PLANTED).length, 4)
    const rel = 'src/server/verify/inline/race-twin-request-identity.ts'
    assert.deepEqual(hits(rel, readFileSync(join(REPO_ROOT, rel), 'utf8')), [], rel)
  })

  it('the three migrated real sites scan clean', () => {
    for (const rel of [
      'src/server/kernel/support/tenancy-third-party-reach.ts',
      'src/server/kernel/invariants/impact-step-binding.ts',
      'src/server/protocol/codecs/jsonrpc-ws.ts',
    ])
      assert.deepEqual(hits(rel, readFileSync(join(REPO_ROOT, rel), 'utf8')), [], rel)
  })
})

describe('rules 13-15 lossy identity keys: real script process', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const fixture = (src: string, pending: Record<string, number> | null): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-identity-keys-'))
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
    if (pending !== null)
      writeFileSync(
        join(root, LOSSY_IDENTITY_KEYS_PENDING_FILE),
        JSON.stringify({ version: 1, description: 'fixture', pending }),
      )
    return root
  }
  const run = (root: string) =>
    spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-lossless-binding-firewall.ts'), '--root', root],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
    )

  it('fails the planted keys outside the ratchet (no baseline file: strictest)', () => {
    const r = run(fixture(PLANTED, null))
    assert.equal(r.status, 1, r.stderr)
    assert.ok(
      r.stderr.includes(`${KERNEL_FILE}: 4 lossy identity key(s) in a file outside the ratchet`),
      r.stderr,
    )
    assert.ok(r.stderr.includes('6:unencoded-query-rejoin'), r.stderr)
    assert.ok(r.stderr.includes('2:parsed-number-identity'), r.stderr)
  })

  it('holds at the baseline and fails when it grows', () => {
    assert.equal(run(fixture(PLANTED, { [KERNEL_FILE]: 4 })).status, 0)
    const grown = run(fixture(PLANTED, { [KERNEL_FILE]: 3 }))
    assert.equal(grown.status, 1, grown.stderr)
    assert.ok(grown.stderr.includes('lossy identity keys grew 3 -> 4'), grown.stderr)
  })

  it('walks a kernel-exchange builder outside the rule 1-12 scope (§4)', () => {
    const root = fixture(MIGRATED, null)
    const adapter = 'src/server/verify/inline/planted-adapter.ts'
    mkdirSync(join(root, dirname(adapter)), { recursive: true })
    writeFileSync(join(root, adapter), `${PLANTED}\n`)
    const r = run(root)
    assert.equal(r.status, 1, r.stderr)
    assert.ok(
      r.stderr.includes(`${adapter}: 4 lossy identity key(s) in a file outside the ratchet`),
      r.stderr,
    )
  })

  it('passes the migrated twin', () => {
    const r = run(fixture(MIGRATED, null))
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
  })
})
