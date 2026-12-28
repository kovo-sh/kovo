/** Which Kovo made a run: resolved from Kovo's own checkout, package or `KOVO_VERSION`, once per process, and recorded with the run. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  ensureEffectiveConfigRecorded,
  resolveKovoVersion,
} from '../src/server/orchestration/execution-lanes.ts'
import { readKovoVersion } from '../src/server/core/config/index.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import { Store } from '../src/server/store.ts'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-version-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const gitEnv = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')),
)
const gitIn = (dir: string) => (args: readonly string[]) =>
  execFileSync('git', ['-C', dir, ...args], {
    ...{ encoding: 'utf8', env: gitEnv, stdio: ['ignore', 'pipe', 'ignore'] },
  })

const writePackage = (dir: string, fields: object) =>
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'kovo', ...fields }))

/** A checkout with one commit; returns the commit's first 10 digits. */
function makeCheckout(dir: string): string {
  const git = gitIn(dir)
  writePackage(dir, { version: '9.9.9' })
  git(['init', '-q'])
  git(['add', '.'])
  const author = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.test',
    '-c',
    'commit.gpgsign=false',
  ]
  git([...author, 'commit', '-q', '-m', 'first'])
  return git(['rev-parse', 'HEAD']).slice(0, 10)
}

/** The version of the Kovo in `appRoot` when the environment holds `env`. */
const versionOf = (appRoot: string, env: { KOVO_VERSION?: string } = {}) =>
  resolveKovoVersion({ appRoot, git: gitIn(appRoot), configuredVersion: readKovoVersion(env) })

test('a checkout is named by its commit, and marked when it has uncommitted changes', t => {
  const dir = tempDir(t)
  const commit = makeCheckout(dir)
  assert.match(commit, /^[0-9a-f]{10}$/)
  assert.equal(versionOf(dir), commit)
  writeFileSync(join(dir, 'new.ts'), '')
  assert.equal(versionOf(dir), `${commit}-dirty`)
})

test('without a checkout the package version is used, and none is made up', t => {
  const dir = tempDir(t)
  assert.equal(versionOf(dir), null)
  writePackage(dir, {})
  assert.equal(versionOf(dir), null)
  writePackage(dir, { version: ' ' })
  assert.equal(versionOf(dir), null)
  writePackage(dir, { version: '1.2.3' })
  assert.equal(versionOf(dir), '1.2.3')
})

test('a missing git falls back to the package; a repository around Kovo is not its checkout', t => {
  const dir = tempDir(t)
  makeCheckout(dir)
  const source = { appRoot: dir, configuredVersion: null }
  assert.equal(resolveKovoVersion({ ...source, git: () => null }), '9.9.9')
  const noStatus = (args: readonly string[]) => (args[0] === 'status' ? null : gitIn(dir)(args))
  assert.equal(resolveKovoVersion({ ...source, git: noStatus }), '9.9.9')
  const installed = join(dir, 'vendor')
  mkdirSync(installed)
  writePackage(installed, { version: '1.2.3' })
  assert.equal(versionOf(installed), '1.2.3')
})

test('a stale KOVO_VERSION never names a checkout', t => {
  const dir = tempDir(t)
  const commit = makeCheckout(dir)
  const stale = { KOVO_VERSION: '156579f44f' }
  assert.equal(versionOf(dir, stale), commit)
  writePackage(dir, {})
  assert.equal(versionOf(dir, stale), `${commit}-dirty`)
  const unreadable = { appRoot: dir, git: () => null, configuredVersion: readKovoVersion(stale) }
  assert.equal(resolveKovoVersion(unreadable), null, 'not even when git cannot read it')
})

test('without a checkout the package version wins over KOVO_VERSION', t => {
  const dir = tempDir(t)
  writePackage(dir, { version: '1.2.3' })
  assert.equal(versionOf(dir, { KOVO_VERSION: '156579f44f' }), '1.2.3')
  writePackage(dir, { version: 'dev' })
  assert.equal(versionOf(dir, { KOVO_VERSION: '156579f44f' }), '156579f44f')
  assert.equal(versionOf(dir), null)
})

test('without a checkout or package version KOVO_VERSION is used, unless it is blank or dev', t => {
  const dir = tempDir(t)
  const check = () => {
    for (const version of ['156579f44f', '156579f44f-dirty'])
      assert.equal(versionOf(dir, { KOVO_VERSION: version }), version)
    assert.equal(versionOf(dir, { KOVO_VERSION: ' 156579f44f\n' }), '156579f44f')
    for (const unknown of ['dev', 'DEV', ' Dev ', '', ' '])
      assert.equal(versionOf(dir, { KOVO_VERSION: unknown }), null, JSON.stringify(unknown))
    assert.equal(versionOf(dir), null)
  }
  check() // no package.json at all
  writePackage(dir, {})
  check()
})

test('a run of a packaged copy records the KOVO_VERSION of its process', t => {
  const app = tempDir(t)
  writePackage(app, {})
  const lanes = new URL('../src/server/orchestration/execution-lanes.ts', import.meta.url).href
  const code = `import { resolveKovoVersion } from ${JSON.stringify(lanes)}
console.log(JSON.stringify(resolveKovoVersion()))`
  const stdout = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    ...{ encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    env: { ...process.env, KOVO_APP_ROOT: app, KOVO_VERSION: '156579f44f-dirty' },
  })
  assert.equal(stdout.trim(), '"156579f44f-dirty"')
})

test('each run records the version, and git is asked only once per process', t => {
  const dir = tempDir(t)
  const app = join(dir, 'app')
  const bin = join(dir, 'bin')
  for (const folder of [app, bin]) mkdirSync(folder)
  const commit = makeCheckout(app)
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const calls = join(dir, 'calls')
  writeFileSync(join(bin, 'git'), `#!/bin/sh\necho "$*" >> '${calls}'\nexec '${realGit}' "$@"\n`)
  chmodSync(join(bin, 'git'), 0o755)
  const { PATH, KOVO_APP_ROOT } = process.env
  t.after(() => {
    process.env.PATH = PATH
    if (KOVO_APP_ROOT === undefined) delete process.env.KOVO_APP_ROOT
    else process.env.KOVO_APP_ROOT = KOVO_APP_ROOT
  })
  process.env.PATH = `${bin}${delimiter}${PATH}`
  process.env.KOVO_APP_ROOT = app

  const store = new Store(join(dir, 'data'))
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
    environment: 'public',
  })
  const ctx = {
    ...{ storage: store, deterministicOnly: true, runMaxDurationMs: () => 60_000 },
    safeEvent: store.event.bind(store),
  } as unknown as ExecutionContext
  const recordedDetail = () => {
    const { id } = store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
      ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
    })
    ensureEffectiveConfigRecorded(ctx, store.run(id), [])
    const [event, ...more] = store.eventsOfKinds(id, ['run.effective_config'])
    assert.deepEqual(more, [])
    return event?.detail as Record<string, unknown>
  }
  const first = recordedDetail()
  assert.equal(first.kovoVersion, commit)
  assert.equal(first.sdkVersion, 'kovo_verify/v8', 'the other fields stay')
  const asked = readFileSync(calls, 'utf8')
  assert.equal(asked.trim().split('\n').length, 2, asked)
  writeFileSync(join(app, 'new.ts'), '')
  assert.equal(recordedDetail().kovoVersion, commit)
  assert.equal(readFileSync(calls, 'utf8'), asked)
})
