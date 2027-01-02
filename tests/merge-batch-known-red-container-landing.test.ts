/**
 * A container suite that main has broken, under the real landing step: which branches land over it and which stay out. The
 * lanes, the suite runner and its node:test run are real too, on a simulated pool of two nodes
 * (`merge-batch-known-red-container.test.ts` has the rule itself).
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { BOTH, git as gitIn, ROOT, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const SUITE = 'tests/boxes-docker.test.ts'
/** In two parts: a file that holds the whole tag is a container suite itself for the landing step, which then asks for image `x`. */
const TAG = ['@landing', 'docker-images x'].join('-')

/** Main's own broken case, then a case of the product code that the branch changes. */
const MAIN_RED = `/**
 * ${TAG}
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { stop } from '../product.mjs'
test('main has broken this one', () => assert.equal(1, 2))
`
const LATER = `test('a stop gives the box back', async () => { await delay(200); assert.equal(await stop(), 'given back') })
test('a box starts again', () => {})
`
const GOOD = `export const stop = async () => 'given back'\n`

/**
 * Main holds `suite` over GOOD product code, and a branch changes the product code and the suite. Only the ordinary gate and
 * the kernel review are injected.
 */
async function land(t: TestContext, suite: string, product: string, changed = suite) {
  const s = sandbox(t, 1)
  const { dir, local } = s
  const write = (file: string, text: string) => writeFileSync(join(local, file), text)
  const commit = (m: string) => {
    gitIn(local, 'add', '-A')
    gitIn(local, 'commit', '-qm', m)
  }
  for (const d of ['tests', 'scripts']) mkdirSync(join(local, d))
  for (const d of ['tmp', 'gate', 'docker-bin']) mkdirSync(join(dir, d))
  gitIn(local, 'checkout', '-q', 'main')
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write(SUITE, suite)
  write('product.mjs', GOOD)
  commit('main')
  const base = gitIn(local, 'rev-parse', 'main')
  gitIn(local, 'checkout', '-qb', 'b1')
  write('product.mjs', product)
  write(SUITE, `${changed}// touched, so that the landing runs it\n`)
  commit('b1')
  gitIn(local, 'checkout', '-q', 'main')
  // The landing host, in its checkout of the tip, has no daemon; the pool nodes have one.
  const noDaemon = 'case "$PWD" in *kovo-merge-batch-landing-*) exit 1 ;; esac\nexit 0\n'
  fakeTool(join(dir, 'docker-bin/docker'), noDaemon)
  const driver = join(dir, 'driver.mts')
  const batch = pathToFileURL(join(ROOT, 'scripts/merge-batch.mjs')).href
  const opts = {
    ...{ repo: local, branches: ['b1'], base: 'main', stateDir: join(dir, 'gate') },
    ...{ remoteGate: 'off', opusReview: false },
  }
  writeFileSync(
    driver,
    `const { runMergeBatch } = await import(${JSON.stringify(batch)})
const s = await runMergeBatch(${JSON.stringify(opts)}, {
  gate: async () => ({ ok: true }),
  kernelReview: () => ({ ok: true }),
  skipSync: true,
  flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
  rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
  rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
  smartTriageModel: async () => ({ ok: false, error: 'no model here' }),
})
process.stdout.write('\\nSTATUS ' + s.results.map(r => r.status).join() + '\\n')
`,
  )
  const who = { NAME: 't', EMAIL: 't@t' }
  const ids = Object.entries(who).flatMap(([k, v]) => [
    [`GIT_AUTHOR_${k}`, v],
    [`GIT_COMMITTER_${k}`, v],
  ])
  const env = {
    ...s.suiteRun(BOTH, 'unused').env,
    ...Object.fromEntries(ids),
    KOVO_MERGE_DOCKER_SUITE_CMD: '',
    PATH: `${join(dir, 'docker-bin')}:${process.env.PATH}`,
  }
  const r = await spawnAsync(t, process.execPath, [driver], { cwd: local, env, signal: t.signal })
  const status = /^STATUS (.*)$/m.exec(r.stdout)?.[1]
  const moved = gitIn(local, 'rev-parse', 'main') !== base
  const ran = r.stderr.match(/^POST_JOB_OFFLOAD host=/gm)?.length ?? 0
  assert.ok(ran >= 2, `the suite ran on the pool: ${r.stderr}`)
  const said = r.stderr.split('\n').filter(l => /KNOWN_RED_CONTAINER|failed cases:/.test(l))
  return { got: [status, moved], log: `${said.join('\n')}\n${r.stderr.slice(-3000)}` }
}
const REFUSED = ['GATE_FAILED', false]
const LANDED = ['MERGED', true]
const NO_TIMER = (text: string) => text.replace(/^import \{ setTimeout.*\n/m, '')

describe('the real landing step over the real lanes', { concurrency: 3 }, () => {
  test('control: a later case that the branch breaks by a plain failure keeps it out', async t => {
    const r = await land(t, MAIN_RED + LATER, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  test('a branch whose product code ends the test process in a later case stays out', async t => {
    const r = await land(
      t,
      MAIN_RED + LATER,
      `export const stop = async () => { console.error('no box to give back'); process.exit(1) }\n`,
    )
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  test('a branch that breaks the second of two cases of one name stays out', async t => {
    const twice = `for (const want of ['another answer', 'given back'])
  test('a stop gives the box back', async () => assert.equal(await stop(), want))
`
    const head = NO_TIMER(MAIN_RED.replace(/^test\(.*\n/m, ''))
    const r = await land(t, head + twice, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
  })

  for (const [where, suite] of [
    [
      'in an `after` hook',
      `test('a box starts again', () => {})\nafter(async () => { await delay(200); await stop() })\n`,
    ],
    ['after the last case', `test('a box starts again', () => { setTimeout(stop, 200) })\n`],
  ] as const)
    test(`a branch whose product code ends the test process ${where}, once every case has ended, stays out`, async t => {
      const head = MAIN_RED.replace('{ test }', '{ after, test }')
      const exits = `export const stop = async () => process.exit(1)\n`
      const r = await land(t, head + suite, exits)
      assert.deepEqual(r.got, REFUSED, r.log)
      assert.match(r.log, /^suite failed cases: null$/m, r.log)
    })

  for (const [what, changed, got] of [
    [
      'renames a case that passes on the base',
      LATER.replace('starts again', 'starts anew'),
      REFUSED,
    ],
    ['adds a case that passes', `${LATER}test('one more', () => {})\n`, LANDED],
    ['adds a case that fails', `${LATER}test('one more', () => assert.equal(1, 2))\n`, REFUSED],
  ] as const)
    test(`a branch that ${what} ${got === LANDED ? 'lands' : 'stays out'}`, async t => {
      const r = await land(t, MAIN_RED + LATER, GOOD, MAIN_RED + changed)
      assert.deepEqual(r.got, got, r.log)
      const known = `cases=${JSON.stringify(['main has broken this one'])}`
      assert.equal(r.log.includes(known), got === LANDED, r.log)
    })

  test('two cases of one name, both broken on the base and on the branch: it lands', async t => {
    const twice = `test('main has broken this one', () => assert.equal(2, 3))\n`
    const r = await land(t, MAIN_RED + twice + LATER, GOOD)
    assert.deepEqual(r.got, LANDED, r.log)
    assert.match(r.log, /"name":"main has broken this one","passed":0,"failed":2/)
  })

  test('a case that passes in one run of the base and fails in the other, and fails on the branch: it stays out', async t => {
    // One file per checkout's commit, in the home that both nodes share: the base's first run passes the case.
    const flaky = `import { execFileSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
test('now and then', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD:product.mjs'], { encoding: 'utf8' }).trim()
  const seen = process.env.HOME + '/seen-' + sha
  const again = existsSync(seen)
  writeFileSync(seen, '')
  assert.equal(await stop(), 'given back')
  assert.equal(again, false)
})
`
    const r = await land(t, MAIN_RED + flaky, `export const stop = async () => 'lost'\n`)
    assert.deepEqual(r.got, REFUSED, r.log)
    assert.match(r.log, / is better on \["now and then"\]/)
  })
})
