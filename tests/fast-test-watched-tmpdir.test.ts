/**
 * `KOVO_WATCHED_TMPDIR` and the `@watches-folder` header mark: where the real runners make the sandbox of a marked and of
 * an unmarked test file, and who removes what a killed run left in the watched root. Real runner processes only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { currentOwner } from '../scripts/lib/boot-safe-lock.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const MARK = ['@', 'watches-folder'].join('')
const ISOLATED = `// ${['@', 'isolated'].join('')}: pinned to its own process\n`
const MARKED = `// ${MARK}: the fixture says so\n`

/** Two short roots, and a repository of fixtures that the real scripts run. */
function rigOf(t: TestContext) {
  const dir = mkdtempSync('/tmp/kz-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [usual, watched, repo] = [join(dir, 'u'), join(dir, 'w'), join(dir, 'repo')]
  for (const d of [usual, watched, join(repo, 'tests')]) mkdirSync(d, { recursive: true })
  for (const d of ['scripts', 'node_modules', 'src'])
    symlinkSync(join(REPO_ROOT, d), join(repo, d), 'dir')
  const quarantine = join(dir, 'QUARANTINE.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const seen = (name: string) => join(dir, `${name}.seen`)
  return {
    ...{ dir, usual, watched, repo },
    /** A test file that notes its TMPDIR, after running `body`. */
    fixture: (name: string, header: string, body = '') =>
      writeFileSync(
        join(repo, `tests/${name}.test.ts`),
        `${header}import { existsSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('notes', async () => {
  ${body}
  writeFileSync(${JSON.stringify(seen(name))}, tmpdir())
})
void [existsSync, delay]
`,
      ),
    /** The root that holds the sandbox `<root>/kr-XXXXXX/<sandbox>/t` the file ran in. */
    rootOf: (name: string) => resolve(readFileSync(seen(name), 'utf8'), '../../..'),
    run: (args: readonly string[], env: NodeJS.ProcessEnv) =>
      spawnAsync(t, 'bash', [join(repo, 'scripts/run-fast-tests.sh'), ...args], {
        cwd: repo,
        env: {
          ...process.env,
          TMPDIR: usual,
          KOVO_TMPDIR: join(dir, 'scratch'),
          KOVO_CACHE_DIR: join(dir, 'cache'),
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_FAST_TEST_COMPILE_CACHE: '0',
          KOVO_NO_FLAKE_RETRY: '1',
          KOVO_WATCHED_TMPDIR: undefined,
          ...env,
        },
        signal: t.signal,
      }),
    full: ['--suites-only', '--tests-dir', join(repo, 'tests'), '--quarantine', quarantine],
  }
}

describe('the sandbox root of a test file', { concurrency: 2 }, () => {
  for (const set of [true, false])
    test(`KOVO_WATCHED_TMPDIR ${set ? 'set: only marked files get it' : 'unset: every file gets the usual root'}`, async t => {
      const rig = rigOf(t)
      rig.fixture('warm-marked', MARKED)
      rig.fixture('warm-plain', '')
      rig.fixture('own-marked', ISOLATED + MARKED)
      rig.fixture('own-plain', ISOLATED)
      const env = set ? { KOVO_WATCHED_TMPDIR: rig.watched } : {}
      const marked = set ? rig.watched : rig.usual
      const names = ['warm-marked', 'warm-plain', 'own-marked', 'own-plain']
      const scoped = ['--files', names.map(n => `tests/${n}.test.ts`).join(',')]
      for (const args of [rig.full, scoped]) {
        const res = await rig.run(args, env)
        assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
        assert.deepEqual(names.map(rig.rootOf), [marked, rig.usual, marked, rig.usual])
      }
      assert.deepEqual(readdirSync(rig.watched), [], 'a run removes its sandboxes')
    })

  test('a mark without a reason stops both runners and names the file', async t => {
    const rig = rigOf(t)
    rig.fixture('bare', `// ${MARK}\n`)
    for (const args of [rig.full, ['--files', 'tests/bare.test.ts']]) {
      const res = await rig.run(args, {})
      assert.notEqual(res.status, 0)
      assert.match(
        res.stdout + res.stderr,
        /tests\/bare\.test\.ts: @watches-folder needs a reason/,
      )
    }
  })

  test('a watched root too long for socket paths is an error, never another root', async t => {
    const rig = rigOf(t)
    rig.fixture('marked', MARKED)
    const long = join(rig.dir, 'a-root-that-is-too-long')
    const res = await rig.run(['--files', 'tests/marked.test.ts'], { KOVO_WATCHED_TMPDIR: long })
    assert.notEqual(res.status, 0)
    assert.match(res.stderr, /KOVO_WATCHED_TMPDIR=\S+ is longer than 24 bytes/)
  })

  test('a run without a marked file still removes what a killed run left in the watched root', async t => {
    const rig = rigOf(t)
    const dead = join(rig.watched, 'kr-killed')
    mkdirSync(join(dead, 'ks-1', 't'), { recursive: true })
    const owner = { ...currentOwner(), pidStart: '1' }
    writeFileSync(join(dead, 'owner'), JSON.stringify({ pid: process.pid, owner }))
    // The sweep runs in the background: the file waits for it, so the runner cannot end before.
    rig.fixture('plain', '', `while (existsSync(${JSON.stringify(dead)})) await delay(20)`)
    const args = ['--files', 'tests/plain.test.ts']
    const res = await rig.run(args, { KOVO_WATCHED_TMPDIR: rig.watched })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    assert.equal(existsSync(dead), false)
  })

  test('a planted fault run by a test file of the real runner: the variable reaches it', async t => {
    const rig = rigOf(t)
    rig.fixture('marked', MARKED)
    const git = (...args: string[]) => {
      const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
      const r = spawnSync('git', [...who, ...args], { cwd: rig.repo, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
    }
    git('init', '--quiet')
    git('add', 'tests')
    git('commit', '--quiet', '-m', 'fixtures')
    const planted = pathToFileURL(join(REPO_ROOT, 'scripts/lib/session-tests-planted.mts')).href
    const patch = `diff --git a/new b/new\nnew file mode 100644\n--- /dev/null\n+++ b/new\n@@ -0,0 +1 @@\n+x\n`
    writeFileSync(
      join(rig.repo, 'tests/fault-list-0-0.test.ts'),
      `${ISOLATED}import { runPlanted } from ${JSON.stringify(planted)}
await runPlanted('tests/marked.test.ts', ${JSON.stringify(patch)})
`,
    )
    const args = ['--files', 'tests/fault-list-0-0.test.ts']
    const res = await rig.run(args, { KOVO_WATCHED_TMPDIR: rig.watched })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    assert.equal(rig.rootOf('marked'), rig.watched)
  })
})
