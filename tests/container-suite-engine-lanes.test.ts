/**
 * A container suite (header line ` * @landing-docker-images <refs>`) reaches the Docker engine in the container phase of a
 * landing and nowhere else: beside that phase, the ordinary shards would compete with it for the same engine. Both lanes
 * run here for real, scripts/run-fast-tests.sh and the command of merge-docker-suite.mts, on small suites. Only the
 * `docker` command is a stand-in: it writes down who asked, and like the real one fails when `DOCKER_HOST` answers nobody.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RUN_SUITE } from '../scripts/lib/merge-docker-suite.mts'
import { ROW_TOOL_DEADLINE_ENV } from '../scripts/lib/merge-train-manifest-conflict.mts'
import { isContainerSuite } from '../scripts/lib/test-file-header.mts'
import { fakeTool } from './helpers/fake-tool.ts'

const ROOT = resolve(import.meta.dirname, '..')
const TAG = ' * @landing-docker-images alpine:3.24.0'
const HEADER = `/**\n * A suite.\n *\n${TAG}\n */\n`

/** One case without an engine, and one that skips when there is none, unless there must be one. */
const body = (name: string) => `import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
test('needs no engine', () => {})
test('asks the engine', t => {
  if (spawnSync('docker', ['version', '${name}']).status === 0) return
  if (process.env.KOVO_REQUIRE_DOCKER_TESTS === '1') throw new Error('no engine')
  t.skip('no Docker engine')
})
`
const SUITES: Readonly<Record<string, string>> = {
  'warm.test.ts': HEADER + body('warm'),
  'isolated.test.ts': `// @isolated: a process of its own\n${HEADER}${body('isolated')}`,
  'plain.test.ts': body('plain'),
  // As landing-docker-first.test.ts: the tag is in the text of a fixture.
  'text.test.ts': `${body('text')}export const FIXTURE = \`\n${HEADER.replaceAll('*/', '* /')}\`\n`,
}

function rig(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'engine-lanes-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, tests, log] = [join(dir, 'bin'), join(dir, 'tests'), join(dir, 'asked')]
  mkdirSync(bin)
  mkdirSync(tests)
  for (const [name, text] of Object.entries(SUITES)) writeFileSync(join(tests, name), text)
  fakeTool(
    join(bin, 'docker'),
    `[ "$1" = version ] || exit 0
case "\${DOCKER_HOST-}" in unix:///nonexistent/*) exit 1 ;; esac
echo "$2" >>'${log}'
`,
  )
  const { NODE_TEST_CONTEXT: _runner, DOCKER_HOST: _host, ...inherited } = process.env
  const env = {
    ...{ ...inherited, PATH: `${bin}:${process.env.PATH}`, KOVO_FAST_TEST_TIMINGS: '0' },
    // As under the gate's runner: these few small files do not queue for the test slots of the host.
    ...{ KOVO_CACHE_DIR: join(dir, 'cache'), KOVO_STATE_DIR: join(dir, 'state') },
  }
  /** Who reached the engine since the last look. */
  const reached = () => {
    const names = existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : []
    rmSync(log, { force: true })
    return names.sort()
  }
  return { dir, tests, env, reached }
}

test('in the ordinary shards the engine cases of a container suite skip, and no other test loses its engine', t => {
  const { tests, env, reached } = rig(t)
  const run = (...args: string[]) => {
    const script = ['scripts/run-fast-tests.sh', '--suites-only', '--jobs', '2', ...args]
    const r = spawnSync('bash', script, { cwd: ROOT, encoding: 'utf8', env })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stdout
  }
  const report = JSON.parse(run('--json', '--tests-dir', tests)) as {
    files: { file: string; pass: number; skipped: number; mode: string }[]
  }
  assert.deepEqual(
    Object.fromEntries(report.files.map(f => [f.file, [f.mode, f.pass, f.skipped]])),
    {
      'tests/warm.test.ts': ['warm', 1, 1],
      'tests/isolated.test.ts': ['isolated', 1, 1],
      'tests/plain.test.ts': ['warm', 2, 0],
      'tests/text.test.ts': ['warm', 2, 0],
    },
  )
  assert.deepEqual(reached(), ['plain', 'text'])
  // The gate runs a failed file again on `main` with `--files`: the two must see the same engine.
  run('--files', ['warm.test.ts', 'plain.test.ts'].map(name => join(tests, name)).join(','))
  assert.deepEqual(reached(), ['plain'])
})

test('the container phase gives the same suite its engine', t => {
  const { dir, tests, env, reached } = rig(t)
  const suite = join(tests, 'warm.test.ts')
  const deadline = String(Math.floor(Date.now() / 1000) + 600)
  const args = ['-c', RUN_SUITE, 'merge-docker-suite', suite, '0', '0', 'alpine:3.24.0']
  const r = spawnSync('bash', args, {
    ...{ cwd: ROOT, encoding: 'utf8' },
    env: { ...env, HOME: dir, [ROW_TOOL_DEADLINE_ENV]: deadline },
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /pass 2\b/)
  assert.match(r.stderr, /skipped 0\b/)
  assert.deepEqual(reached(), ['warm'])
})

test('only a tag line in the comments before the code makes a container suite', () => {
  const code = `import 'node:test'\n`
  for (const yes of [HEADER, `#!/usr/bin/env node\n${HEADER}`, `// a\n\n/* b */\n${HEADER}${code}`])
    assert.equal(isContainerSuite(yes), true, yes)
  // The same lines that docker-suite-pick.mts finds: a file it does not run keeps its engine here.
  const notTheLine = [`//${TAG}\n`, `/**${TAG} */\n`, `/**\n *  ${TAG.slice(3)}\n */\n`]
  const noRefs = '/**\n * @landing-docker-images \n */\n'
  for (const no of [code, code + HEADER, `const s = \`\n${HEADER}\``, noRefs, ...notTheLine])
    assert.equal(isContainerSuite(no), false, no)
  const source = (name: string) => readFileSync(join(ROOT, 'tests', name), 'utf8')
  assert.equal(isContainerSuite(source('lab-vm-sqlite-volume-missing-dir-owner.test.ts')), true)
  assert.equal(isContainerSuite(source('landing-docker-first.test.ts')), false)
  assert.equal(isContainerSuite(source('container-suite-engine-lanes.test.ts')), false)
})
