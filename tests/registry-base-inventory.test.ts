/**
 * Scoped registry base resolver + identity inventory diff (`scripts/lib/registry-base.mts`,
 * `scripts/lib/registry-inventory.mts`): real temp git repos and real-process CLI runs show an unresolvable base
 * fails closed (exit 2), a malformed historical base record only warns while a malformed current-tree record fails
 * closed, an equal-count identity swap is caught as an addition, and shrink-only / monotonic-floor enforcement
 * honours the explicit flags and `Registry-add:` / `Verdict-flip:` trailers.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildInventory,
  diffInventory,
  enforceInventory,
} from '../scripts/lib/registry-inventory.mts'
import { jsonRecordCodec, resolveScenarioBase } from '../scripts/lib/registry-base.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'lib', 'registry-base.mts')
const DIR = 'tests/scenarios'

function sh(cwd: string, args: readonly string[]): string {
  const res = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(res.status, 0, `git ${args.join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

function writeRecord(root: string, name: string, body: unknown): void {
  mkdirSync(join(root, DIR), { recursive: true })
  writeFileSync(join(root, DIR, name), typeof body === 'string' ? body : JSON.stringify(body))
}

function commit(root: string, message: string): void {
  sh(root, ['add', '-A'])
  sh(root, ['commit', '-q', '--allow-empty', '-m', message])
}

function repo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'registry-base-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  sh(root, ['init', '-q', '-b', 'main'])
  sh(root, ['config', 'user.email', 'qa@example.test'])
  sh(root, ['config', 'user.name', 'qa'])
  writeRecord(root, 'a.json', { id: 'a', status: 'active', oracle: 'x' })
  writeRecord(root, 'b.json', { id: 'b', status: 'candidate', oracle: 'y' })
  commit(root, 'base')
  sh(root, ['checkout', '-q', '-b', 'work'])
  return root
}

function run(root: string, args: readonly string[], env: NodeJS.ProcessEnv = {}) {
  const res = spawnSync(process.execPath, [SCRIPT, '--dir', DIR, ...args], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_BASE_REF: '', ...env },
  })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

test('unresolvable --base and KOVO_GATE_BASE_REF fail closed with exit 2', t => {
  const root = repo(t)
  const viaArg = run(root, ['--base', 'no-such-ref'])
  assert.equal(viaArg.status, 2, viaArg.stderr)
  assert.match(viaArg.stderr, /unresolvable-base.*no-such-ref/)
  const viaEnv = run(root, [], { KOVO_GATE_BASE_REF: 'missing-env-ref' })
  assert.equal(viaEnv.status, 2, viaEnv.stderr)
  assert.match(viaEnv.stderr, /missing-env-ref/)
  assert.equal(run(root, []).status, 0, 'defaults to main when neither --base nor env is set')
  const resolved = resolveScenarioBase({ root, baseArg: null, env: { KOVO_GATE_BASE_REF: '  ' } })
  assert.equal(resolved.kind === 'resolved' && resolved.ref, 'main')
})

test('malformed historical base record warns; malformed current-tree record fails closed', t => {
  const root = repo(t)
  sh(root, ['checkout', '-q', 'main'])
  writeRecord(root, 'c.json', '{not json')
  commit(root, 'bad history')
  sh(root, ['checkout', '-q', 'work'])
  sh(root, ['reset', '-q', '--hard', 'main'])
  rmSync(join(root, DIR, 'c.json'))
  commit(root, 'drop bad record')
  const warned = run(root, [])
  assert.equal(warned.status, 0, warned.stderr)
  assert.match(warned.stderr, /WARN \[malformed-base-record\].*c\.json/)

  writeRecord(root, 'd.json', { status: 'active' })
  const failed = run(root, ['--allow-additions'])
  assert.equal(failed.status, 2, failed.stderr)
  assert.match(failed.stderr, /malformed-current-record.*d\.json/)
})

test('equal-count identity swap is an addition even though the count is flat', t => {
  const root = repo(t)
  rmSync(join(root, DIR, 'b.json'))
  writeRecord(root, 'z.json', { id: 'z', status: 'candidate', oracle: 'y' })
  commit(root, 'swap b for z')
  const res = run(root, ['--json'])
  assert.equal(res.status, 1, res.stderr)
  const out = JSON.parse(res.stdout)
  assert.deepEqual(out.added, ['z'])
  assert.deepEqual(out.removed, ['b'])
  assert.equal(out.identitySwap, true)
  assert.deepEqual(
    out.violations.map((v: { kind: string }) => v.kind),
    ['added_without_allow'],
  )
})

test('shrink-only: removal passes, additions need the flag or Registry-add trailer', t => {
  const root = repo(t)
  rmSync(join(root, DIR, 'b.json'))
  commit(root, 'drop candidate b')
  assert.equal(run(root, []).status, 0, 'removing a non-active record is a shrink')

  writeRecord(root, 'n.json', { id: 'n', status: 'candidate', oracle: 'q' })
  commit(root, 'add n')
  assert.equal(run(root, []).status, 1)
  assert.equal(run(root, ['--allow-additions']).status, 0)
  sh(root, ['commit', '-q', '--allow-empty', '-m', 'allow\n\nRegistry-add: n (C103 scenario)'])
  assert.equal(run(root, []).status, 0, 'Registry-add trailer since base allows the addition')
})

test('monotonic floor: active removal or demotion needs Verdict-flip; immutable fields are frozen', t => {
  const root = repo(t)
  writeRecord(root, 'a.json', { id: 'a', status: 'retired', oracle: 'x' })
  commit(root, 'demote a')
  const demoted = run(root, [])
  assert.equal(demoted.status, 1)
  assert.match(demoted.stderr, /floor_regression.*\ba\b/)
  assert.equal(run(root, ['--verdict-flip']).status, 0)

  writeRecord(root, 'a.json', { id: 'a', status: 'active', oracle: 'changed' })
  commit(root, 'edit oracle')
  const edited = run(root, ['--immutable', 'oracle'])
  assert.equal(edited.status, 1)
  assert.match(edited.stderr, /immutable_edit.*oracle of a/)

  writeRecord(root, 'a.json', { id: 'a', status: 'active', oracle: 'x' })
  rmSync(join(root, DIR, 'a.json'))
  commit(root, 'remove active a\n\nVerdict-flip: a retired by C103')
  assert.equal(run(root, ['--immutable', 'oracle']).status, 0)
})

test('duplicate ids and a missing current directory fail closed', t => {
  const root = repo(t)
  writeRecord(root, 'a2.json', { id: 'a', status: 'active', oracle: 'x' })
  commit(root, 'dup a')
  const dup = run(root, [])
  assert.equal(dup.status, 1)
  assert.match(dup.stderr, /duplicate_id.*a\.json, tests\/scenarios\/a2\.json/)

  rmSync(join(root, DIR), { recursive: true })
  commit(root, 'delete registry')
  const missing = run(root, ['--verdict-flip'])
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /missing_directory/)
})

test('missing base directory bootstraps: every current record is an addition', () => {
  const codec = jsonRecordCodec([])
  const base = buildInventory(DIR, null, codec)
  const next = buildInventory(
    DIR,
    [{ file: `${DIR}/a.json`, record: { id: 'a', status: 'active' } }],
    codec,
  )
  const diff = diffInventory(base, next, codec)
  assert.deepEqual([...diff.added], ['a'])
  assert.deepEqual(diff.missingDirectory, ['base'])
  assert.equal(
    enforceInventory(diff, next, { allowAdditions: false, verdictFlip: false }).length,
    1,
  )
  assert.equal(enforceInventory(diff, next, { allowAdditions: true, verdictFlip: false }).length, 0)
})
