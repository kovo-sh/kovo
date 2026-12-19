import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { injectLeaseWithTurn0Neighborhood } from '../scripts/lib/dispatch-lease-prompt-inject.mts'
import {
  formatNodeTestCommand,
  outlineTopLevelSymbols,
} from '../scripts/lib/turn0-symbol-outline.mts'

const SOURCE = [
  "import { x } from './x.ts'", // L1
  '', // L2
  '/** Docs are not part of the range start. */', // L3
  'export function foo(a: number, { b }: { b: string }, ...rest: string[]): void {', // L4
  '  void a', // L5
  '}', // L6
  '', // L7
  'export interface Bar {', // L8
  '  id: string', // L9
  '}', // L10
  'type Local = string', // L11
  'const helper = async (n: number) => n', // L12
  'const plainValue = 3', // L13
  'export const LIMIT = 4, OTHER = 5', // L14
  'export class Baz {}', // L15
  "export { x as y } from './x.ts'", // L16
  'export default foo', // L17
].join('\n')

test('outline lists top-level declarations with exact 1-based line ranges', () => {
  const lines = outlineTopLevelSymbols(SOURCE, 'src/a.ts').map(
    e => `L${e.startLine}-L${e.endLine} ${e.signature}`,
  )
  assert.deepEqual(lines, [
    'L4-L6 export function foo(a, {…}, ...rest)',
    'L8-L10 export interface Bar',
    'L11-L11 type Local',
    'L12-L12 const helper = async (n) =>',
    'L14-L14 export const LIMIT, OTHER',
    'L15-L15 export class Baz',
    "L16-L16 export { x as y } from './x.ts'",
    'L17-L17 export default',
  ])
})

test('node --test command filters to runnable test files, sorted and de-duplicated', () => {
  assert.equal(
    formatNodeTestCommand(['tests/b.test.ts', 'tests/helpers/h.ts', 'tests/a.test.mts', 'tests/b.test.ts']),
    'node --test tests/a.test.mts tests/b.test.ts',
  )
  assert.equal(formatNodeTestCommand(['tests/helpers/h.ts']), null)
})

function git(cwd: string, ...args: string[]): void {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
}

function fixtureRepo(): { repo: string; cache: string; cleanup: () => void } {
  const root = mkdtempSync(join(tmpdir(), 'turn0-outline-'))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  mkdirSync(join(repo, 'tests', 'helpers'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'lib', 'mod.mts'), 'export function run(a: string) {\n  return a\n}\n')
  writeFileSync(
    join(repo, 'tests', 'mod.test.ts'),
    "import { run } from '../scripts/lib/mod.mts'\nrun('a')\n",
  )
  writeFileSync(join(repo, 'tests', 'helpers', 'h.ts'), "export * from '../../scripts/lib/mod.mts'\n")
  writeFileSync(join(repo, 'tests', 'own.test.ts'), 'export const ok = 1\n')
  git(repo, 'init', '-q')
  git(repo, 'add', '.')
  git(repo, '-c', 'user.email=t@example.invalid', '-c', 'user.name=t', 'commit', '-qm', 'init')
  return { repo, cache: join(root, 'cache'), cleanup: () => rmSync(root, { recursive: true, force: true }) }
}

test('LEASE_BRIEF neighborhood carries line-range outlines, [new file] markers and the exact node --test command', t => {
  const { repo, cache, cleanup } = fixtureRepo()
  t.after(cleanup)
  const { neighborhood, injection } = injectLeaseWithTurn0Neighborhood({
    promptText: '# Brief',
    lease: ['scripts/lib/mod.mts', 'scripts/lib/planned.mts', 'tests/own.test.ts'],
    allowKernel: false,
    repoDir: repo,
    cacheDir: cache,
    maxBytes: 1 << 20,
  })
  assert.equal(neighborhood.kind, 'appended')
  const brief = injection.promptText
  assert.match(brief, /- `L1-L3` `export function run\(a\)`/)
  assert.match(brief, /### `scripts\/lib\/planned\.mts`\n- \[new file\]/)
  assert.match(brief, /```sh\nnode --test tests\/mod\.test\.ts tests\/own\.test\.ts\n```/)
  assert.doesNotMatch(brief, /helpers\/h\.ts\n```/)
  assert.doesNotMatch(brief, /vitest/i)
})

test('repo-symbol-neighborhood CLI prints the outline and command end to end', t => {
  const { repo, cache, cleanup } = fixtureRepo()
  t.after(cleanup)
  const cli = join(import.meta.dirname, '..', 'scripts', 'lib', 'repo-symbol-neighborhood.mts')
  const r = spawnSync(
    process.execPath,
    [cli, '--repo', repo, '--cache-dir', cache, 'scripts/lib/mod.mts', 'scripts/lib/new.mts'],
    { encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /`L1-L3` `export function run\(a\)`/)
  assert.match(r.stdout, /### `scripts\/lib\/new\.mts`\n- \[new file\]/)
  assert.match(r.stdout, /\nnode --test tests\/mod\.test\.ts\n/)
  assert.doesNotMatch(r.stdout, /vitest/i)
})
