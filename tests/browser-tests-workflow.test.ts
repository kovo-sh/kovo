/**
 * `.github/workflows/browser-tests.yml` is the only place where the tests outside `tests/ui` meet both a real Chromium and Docker, so
 * such a file that its rule misses runs nowhere. The workflow's own commands run here: the choice of files on a small tree and on this one, and the step
 * for the tests that need Docker on files that pass, skip and fail. No browser, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { load } from 'js-yaml'

const ROOT = resolve(import.meta.dirname, '..')
const PARTS = [1, 2, 3, 4, 'docker'] as const
type Part = (typeof PARTS)[number]

type Step = { name?: string; if?: string; run?: string; env?: Record<string, string> }
const workflow = load(readFileSync(join(ROOT, '.github/workflows/browser-tests.yml'), 'utf8')) as {
  permissions: Record<string, string>
  jobs: Record<string, { strategy: { matrix: { part: Part[] } }; steps: Step[] }>
}
const job = workflow.jobs['browser-tests'] ?? assert.fail('no job browser-tests')
const stepOf = (name: string): Step & { run: string } => {
  const step = job.steps.find(one => one.name === name)
  return step?.run === undefined ? assert.fail(`no step "${name}"`) : { ...step, run: step.run }
}
const CHOOSE = stepOf('Choose the test files of this part')
const RUN_DOCKER = stepOf('Run the browser tests that need Docker')

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-browser-tests-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A step's script as GitHub runs it with its default shell, in `cwd`. */
function runStep(script: string, cwd: string, temp: string, more: Record<string, string>) {
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env
  const done = spawnSync('bash', ['-e', '-c', script], {
    ...{ cwd, encoding: 'utf8' },
    env: { ...env, RUNNER_TEMP: temp, ...more },
  })
  return { code: done.status, text: `${done.stdout}\n${done.stderr}` }
}

function choose(t: TestContext, cwd: string, part: Part, only = '') {
  const temp = tempDir(t)
  const done = runStep(CHOOSE.run, cwd, temp, { PART: String(part), ONLY: only })
  const files = () =>
    readFileSync(join(temp, 'browser-tests-part.txt'), 'utf8').split('\n').filter(Boolean)
  return { ...done, files: done.code === 0 ? files() : [] }
}

function tree(t: TestContext, files: Record<string, string>): string {
  const root = tempDir(t)
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  return root
}

// In two pieces, or the workflow's rule and the guards of browser and Docker tests would take this file for one.
const LAUNCH = `chromium${'.launch'}(`
const LIBRARY = `'playwright${'-core'}'`
const PRODUCTION_LAUNCH = `launchPlaywright${'Chromium'}`
const GAP = `chromium${'Gap'}`
const OPT_IN = `KOVO_REQUIRE_DOCKER${'_TESTS'}`

const DOCKER_TEST = 'tests/lab-docker.test.ts'
const OLD_TREE = {
  'tests/helpers/pages.ts': `import { chromium } from ${LIBRARY}\nawait ${LAUNCH}{})\n`,
  'tests/helpers/app.ts': `import { open } from './pages.ts'\n`,
  'tests/helpers/fake.ts': `export const browser = {}\n`,
  'tests/direct.test.ts': `await ${PRODUCTION_LAUNCH}(options)\n`,
  'tests/gap.test.ts': `if (await ${GAP}()) t.skip()\n`,
  'tests/one-helper.test.ts': `import { open } from './helpers/pages.ts'\n`,
  'tests/sim/two-helpers.test.ts': `import { start } from '../helpers/app.ts'\n`,
  'tests/fake.test.ts': `import { browser } from './helpers/fake.ts' // not app.ts\n`,
  'tests/static.test.ts': `assert.match(source, '${LAUNCH})')\n`,
  'tests/ui/page.test.ts': `import { open } from '../helpers/pages.ts'\n`,
}
const TREE = {
  ...OLD_TREE,
  [DOCKER_TEST]: `import { open } from './helpers/pages.ts'\nprocess.env.${OPT_IN}\n`,
  'tests/other-docker.test.ts': `process.env.${OPT_IN}\n`,
}
const IN_PARTS = [
  'tests/direct.test.ts',
  'tests/gap.test.ts',
  'tests/one-helper.test.ts',
  'tests/sim/two-helpers.test.ts',
]

test('the workflow only reads, and its parts are the ones tested here', () => {
  assert.deepEqual(workflow.permissions, { contents: 'read' })
  assert.deepEqual(job.strategy.matrix.part, PARTS)
  assert.equal(RUN_DOCKER.if, "matrix.part == 'docker'")
  assert.deepEqual(RUN_DOCKER.env, { [OPT_IN]: '1' })
  assert.equal(stepOf('Run the browser tests of this part').if, "matrix.part != 'docker'")
})

test('a test that opens its browser through helpers is chosen, and one that needs Docker has its own job', t => {
  const root = tree(t, TREE)
  const inParts = PARTS.slice(0, 4).flatMap(part => choose(t, root, part).files)
  assert.deepEqual(inParts.toSorted(), IN_PARTS)
  assert.deepEqual(choose(t, root, 'docker').files, [DOCKER_TEST])
})

test('a commit without a browser test that needs Docker is no failure, and the log says so', t => {
  const done = choose(t, tree(t, OLD_TREE), 'docker')
  assert.equal(done.code, 0, done.text)
  assert.deepEqual(done.files, [])
  assert.match(
    done.text,
    /::notice::No browser test that needs Docker runs: this commit has none\./,
  )
})

test('`only` narrows every job, and fails when it matches nothing', t => {
  const root = tree(t, TREE)
  const chosen = (only: string) => PARTS.map(part => choose(t, root, part, only).files)
  assert.deepEqual(chosen('lab-docker'), [[], [], [], [], [DOCKER_TEST]])
  assert.deepEqual(chosen('one-helper'), [['tests/one-helper.test.ts'], [], [], [], []])
  assert.match(choose(t, root, 'docker', 'one-helper').text, /or `only` leaves it out/)
  for (const part of PARTS) assert.equal(choose(t, root, part, 'no-such-file').code, 1)
})

test('on this tree the Firestore lab runs in the Docker job, and no file is in two jobs', t => {
  const chosen = PARTS.map(part => choose(t, ROOT, part))
  for (const { code, text } of chosen) assert.equal(code, 0, text)
  assert.ok(chosen.at(-1)?.files.includes('tests/lab-firestore-docker.test.ts'))
  const all = chosen.flatMap(({ files }) => files)
  assert.equal(new Set(all).size, all.length)
  assert.ok(!all.includes('tests/browser-tests-workflow.test.ts'), 'this file opens no browser')
})

test('the Docker step is green only when every file ran all of its cases', t => {
  const head = `import test from 'node:test'\n`
  const root = tree(t, {
    'good.test.ts': `${head}test('a', () => { if (process.env.${OPT_IN} !== '1') throw new Error('unset') })\n`,
    'bad.test.ts': `${head}test('a', () => { throw new Error('no engine') })\n`,
    'skips.test.ts': `${head}test('a', () => {})\ntest('b', { skip: 'no engine' }, () => {})\n`,
    'empty.test.ts': `export {}\n`,
  })
  const run = (...files: string[]) => {
    const temp = tempDir(t)
    writeFileSync(join(temp, 'browser-tests-part.txt'), files.map(file => `${file}\n`).join(''))
    return runStep(RUN_DOCKER.run, root, temp, RUN_DOCKER.env ?? {})
  }
  const good = run('good.test.ts')
  assert.equal(good.code, 0, good.text)
  assert.equal(run().code, 0, 'an older commit has no such file')
  // A failure does not keep the files after it from running.
  const bad = run('bad.test.ts', 'skips.test.ts', 'empty.test.ts', 'good.test.ts')
  assert.equal(bad.code, 1)
  assert.match(bad.text, /::error::bad\.test\.ts failed\./)
  assert.match(bad.text, /::error::skips\.test\.ts skipped a case, or ran none\./)
  assert.match(bad.text, /::error::empty\.test\.ts skipped a case, or ran none\./)
  assert.doesNotMatch(bad.text, /::error::good/)
})
