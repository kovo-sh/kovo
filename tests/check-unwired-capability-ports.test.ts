/**
 * Write-only capability ports (`scripts/lib/check-unwired-capability-ports.ts`): a handle property that production code
 * fills in and never reads fails; a read through member access, destructuring, `Pick` or a structural view clears it.
 * The last test runs the real `scripts/check-unwired.ts` over a fixture checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main } from '../scripts/check-unwired.ts'
import {
  type CapabilityPortFinding,
  checkCapabilityPorts,
  renderCapabilityPortFinding,
} from '../scripts/lib/check-unwired-capability-ports.ts'
import { createPerTreeProgramCache } from '../scripts/lib/static-program-cache.mts'

const HANDLE = `
export interface Base { readonly inherited: string }
export interface Handle extends Base { readonly journal: () => string[]; readonly id: string }
export const open = (id: string): Handle => ({ id, inherited: 'x', journal: () => [] })
export interface View { readonly id: string; readonly journal: number }
`
const READ_REST = `
import type { Base, Handle } from './handle.ts'
export const rest = (h: Handle, b: Base) => h.id + b.inherited
`
const READ_IN_TEST = `
import { open } from '../src/handle.ts'
open('a').journal()
`

function tree(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'capability-ports-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function check(
  t: TestContext,
  extra: Readonly<Record<string, string>>,
  opts: { readonly exceptions?: readonly string[]; readonly views?: readonly string[] } = {},
): readonly CapabilityPortFinding[] {
  const files = { 'src/handle.ts': HANDLE, 'tests/h.test.ts': READ_IN_TEST, ...extra }
  const rootDir = tree(t, files)
  const programs = createPerTreeProgramCache({
    lockfileSha: '',
    maxBytes: 1024 ** 3,
    onEvict: () => assert.fail('one small tree is never evicted'),
  })
  const program = programs.program(
    { root: rootDir, treeOid: rootDir, checkerTreeOid: '' },
    Object.keys(files),
    {
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      target: ts.ScriptTarget.ES2024,
      lib: ['lib.es5.d.ts'],
      types: [],
      allowImportingTsExtensions: true,
      noEmit: true,
      strict: true,
    },
  )
  return checkCapabilityPorts({
    program,
    rootDir,
    files: Object.keys(files),
    handles: [
      {
        typeName: 'Handle',
        file: 'src/handle.ts',
        views: (opts.views ?? []).map(typeName => ({ typeName, file: 'src/handle.ts' })),
      },
    ],
    exceptions: (opts.exceptions ?? []).map(port => ({ port, reason: 'fixture' })),
    isProduction: rel => !rel.startsWith('tests/'),
  }).findings
}

const WRITE_ONLY: CapabilityPortFinding = {
  kind: 'write_only',
  port: 'Handle.journal',
  writers: ['src/handle.ts:4'],
}

test('a port written in production and read only by a test fails, named TypeName.propName', t => {
  const findings = check(t, { 'src/rest.ts': READ_REST })
  assert.deepEqual(findings, [WRITE_ONLY])
  assert.match(
    renderCapabilityPortFinding(WRITE_ONLY),
    /^FAIL \[write-only-capability-port\]: Handle\.journal is written \(src\/handle\.ts:4\)/,
  )
})

test('a same-named property of another type is not a read', t => {
  const other = `export const f = (o: { journal: number }) => o.journal\n`
  assert.deepEqual(check(t, { 'src/rest.ts': READ_REST, 'src/other.ts': other }), [WRITE_ONLY])
})

test('an assignment to the port is a write, never a read', t => {
  const assign = `
import type { Handle } from './handle.ts'
export const f = (h: { -readonly [K in keyof Handle]: Handle[K] }) => { h.journal = () => [] }
`
  assert.deepEqual(check(t, { 'src/rest.ts': READ_REST, 'src/assign.ts': assign }), [
    { ...WRITE_ONLY, writers: ['src/handle.ts:4', 'src/assign.ts:3'] },
  ])
})

const READS: Readonly<Record<string, string>> = {
  'member access': `(h: Handle) => h.journal()`,
  'optional member access': `(h: Handle | null) => h?.journal()`,
  'element access': `(h: Handle) => h['journal']()`,
  'parameter destructuring': `({ journal }: Handle) => journal()`,
  'renamed destructuring': `(h: Handle) => { const { journal: j } = h; return j() }`,
  'destructuring assignment': `(h: Handle) => { let j; ({ journal: j } = h); return j }`,
  Pick: `(h: Pick<Handle, 'journal'>) => h.journal()`,
  intersection: `(h: Handle & { extra: 1 }) => h.journal()`,
}
for (const [name, read] of Object.entries(READS)) {
  test(`a port with a production reader passes: ${name}`, t => {
    const reader = `import type { Handle } from './handle.ts'\nexport const f = ${read}\n`
    assert.deepEqual(check(t, { 'src/rest.ts': READ_REST, 'src/reader.ts': reader }), [])
  })
}

test('a structural view lends its reads only for a member the handle is assignable to', t => {
  const viewReads = `
import type { Base, View } from './handle.ts'
export const f = (v: View, b: Base) => [v.id, v.journal, b.inherited]
`
  const idOnly = check(t, { 'src/v.ts': viewReads })
  assert.deepEqual(
    idOnly.map(f => f.port),
    ['Handle.journal', 'Handle.id'],
  )
  assert.deepEqual(check(t, { 'src/v.ts': viewReads }, { views: ['View'] }), [WRITE_ONLY])
})

test('an exception holds a write-only port, and fails once the port is read or gone', t => {
  const exceptions = ['Handle.journal']
  assert.deepEqual(check(t, { 'src/rest.ts': READ_REST }, { exceptions }), [])
  const reader = `import type { Handle } from './handle.ts'\nexport const f = (h: Handle) => h.journal()\n`
  const stale = check(t, { 'src/rest.ts': READ_REST, 'src/reader.ts': reader }, { exceptions })
  assert.deepEqual(stale, [
    { kind: 'stale_exception', port: 'Handle.journal', readers: ['src/reader.ts:2'] },
  ])
  assert.match(renderCapabilityPortFinding(stale[0]!), /Handle\.journal is no longer write-only/)
  const gone = check(
    t,
    { 'src/rest.ts': READ_REST },
    { exceptions: ['Handle.journal', 'Handle.gone'] },
  )
  assert.deepEqual(gone, [{ kind: 'stale_exception', port: 'Handle.gone', readers: [] }])
})

test('a handle that is not declared where it is listed fails closed', t => {
  assert.deepEqual(check(t, { 'src/handle.ts': 'export {}\n', 'tests/h.test.ts': '' }), [
    { kind: 'missing_handle', port: 'Handle', file: 'src/handle.ts' },
  ])
})

test('check-unwired: --prod-only and the default mode (real process) exit 1 on a write-only port of a real handle', t => {
  const root = tree(t, {
    'src/server/orchestration/run-session.ts':
      'export interface RunSession { readonly lost: number }\nexport const s: RunSession = { lost: 1 }\n',
  })
  assert.equal(main(['--root', root, '--prod-only']), 1)
  const script = resolve(import.meta.dirname, '../scripts/check-unwired.ts')
  const res = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' })
  assert.equal(res.status, 1, res.stdout + res.stderr)
  assert.match(res.stderr, /\[write-only-capability-port\]: RunSession\.lost is written/)
})
