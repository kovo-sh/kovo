/**
 * Lands branches over a container suite that main has broken, with the real landing step. The lanes, the suite runner and its
 * node:test run are real too, on a simulated pool of two nodes (tests/merge-batch-known-red-container-landing.test.ts and
 * tests/merge-batch-known-red-container-cases.test.ts).
 *
 * The cases of a group share one merge train, which is one process: it lands their branches one after the other, and asks each
 * main about its suite once, as a real train does.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { BOTH, git as gitIn, ROOT, sandbox } from './docker-suite-rig.ts'
import { fakeTool } from './fake-tool.ts'
import { spawnAsync } from './spawn-async.ts'

const SUITE = 'tests/boxes-docker.test.ts'
/** In two parts: a file that holds the whole tag is a container suite itself for the landing step, which then asks for image `x`. */
const TAG = ['@landing', 'docker-images x'].join('-')

/** Main's own broken case, then a case of the product code that the branch changes. */
export const MAIN_RED = `/**
 * ${TAG}
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { stop } from '../product.mjs'
test('main has broken this one', () => assert.equal(1, 2))
`
export const LATER = `test('a stop gives the box back', async () => { await delay(200); assert.equal(await stop(), 'given back') })
test('a box starts again', () => {})
`
export const GOOD = `export const stop = async () => 'given back'\n`

export interface Case {
  readonly what: string
  /** The suite on main. Cases with the same text land on the same main. */
  readonly suite: string
  /** The branch's product code, over GOOD on main. */
  readonly product: string
  /** The branch's suite, when it does more than touch it. */
  readonly changed?: string
  readonly check: (r: Landed) => void
}
interface Landed {
  /** The status of the landing, and whether main moved. */
  readonly got: readonly [string, boolean]
  readonly log: string
}

/** Lands a branch for each of `cases`, one after the other in one train. Only the ordinary gate and the kernel review are injected. */
async function landEach(t: TestContext, cases: readonly Case[]): Promise<readonly Landed[]> {
  const s = sandbox(t, 1)
  const { dir, local } = s
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(local, file)), { recursive: true })
    writeFileSync(join(local, file), text)
  }
  const commit = (m: string) => {
    gitIn(local, 'add', '-A')
    gitIn(local, 'commit', '-qm', m)
  }
  for (const d of ['tmp', 'docker-bin']) mkdirSync(join(dir, d))
  gitIn(local, 'checkout', '-q', 'main')
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write('product.mjs', GOOD)
  commit('main without a suite')
  /** Main with this suite alone: a landing that runs one runs all. */
  const mains = new Map<string, string>()
  const landings = cases.map((c, i) => {
    const branch = `b${i}`
    if (!mains.has(c.suite)) {
      gitIn(local, 'checkout', '-q', '--detach', 'main')
      write(SUITE, c.suite)
      commit('main')
      mains.set(c.suite, gitIn(local, 'rev-parse', 'HEAD'))
    }
    const base = mains.get(c.suite)!
    gitIn(local, 'checkout', '-qb', branch, base)
    write('product.mjs', c.product)
    write(SUITE, `${c.changed ?? c.suite}// touched, so that the landing runs it\n`)
    commit(branch)
    mkdirSync(join(dir, `gate-${branch}`))
    return { branch, base }
  })
  gitIn(local, 'checkout', '-q', 'main')
  // The landing host, in its checkout of the tip, has no daemon; the pool nodes have one.
  const noDaemon = 'case "$PWD" in *kovo-merge-batch-landing-*) exit 1 ;; esac\nexit 0\n'
  fakeTool(join(dir, 'docker-bin/docker'), noDaemon)
  const driver = join(dir, 'driver.mts')
  const train = pathToFileURL(join(ROOT, 'scripts/merge-batch.mjs')).href
  const opts = { repo: local, base: 'main', remoteGate: 'off', opusReview: false }
  writeFileSync(
    driver,
    `import { execFileSync } from 'node:child_process'
const { runMergeBatch } = await import(${JSON.stringify(train)})
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim()
const landed = []
for (const { branch, base } of ${JSON.stringify(landings)}) {
  git('reset', '-q', '--hard', base)
  process.stderr.write('\\n${NEXT}\\n')
  const at = { branches: [branch], stateDir: ${JSON.stringify(join(dir, 'gate-'))} + branch }
  const s = await runMergeBatch({ ...${JSON.stringify(opts)}, ...at }, {
    gate: async () => ({ ok: true }),
    kernelReview: () => ({ ok: true }),
    skipSync: true,
    flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
    rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
    rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
    smartTriageModel: async () => ({ ok: false, error: 'no model here' }),
  })
  landed.push([s.results.map(r => r.status).join(), git('rev-parse', 'main') !== base])
}
process.stdout.write('\\n' + JSON.stringify(landed))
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
  assert.equal(r.status, 0, r.stderr)
  const landed = JSON.parse(r.stdout.split('\n').at(-1) ?? '') as Landed['got'][]
  const logs = r.stderr.split(`\n${NEXT}\n`).slice(1)
  assert.deepEqual([landed.length, logs.length], [cases.length, cases.length], r.stderr)
  return logs.map((stderr, i) => {
    const ran = stderr.match(/^POST_JOB_OFFLOAD host=/gm)?.length ?? 0
    assert.ok(ran >= 2, `the suite ran on the pool: ${stderr}`)
    const said = stderr.split('\n').filter(l => /KNOWN_RED_CONTAINER|failed cases:/.test(l))
    return { got: landed[i]!, log: `${said.join('\n')}\n${stderr.slice(-3000)}` }
  })
}
/** Between the logs of two landings. */
const NEXT = '== the next landing'
export const REFUSED = ['GATE_FAILED', false]
export const LANDED = ['MERGED', true]
export const isRefused = (r: Landed) => assert.deepEqual(r.got, REFUSED, r.log)

/** One test per group, side by side, with one per case in it. */
export function testLandings(groups: Readonly<Record<string, readonly Case[]>>): void {
  test('the real landing step over the real lanes', { concurrency: true }, t =>
    Promise.all(
      Object.entries(groups).map(([name, cases]) =>
        t.test(name, async t => {
          const landed = await landEach(t, cases)
          for (const [i, c] of cases.entries()) await t.test(c.what, () => c.check(landed[i]!))
        }),
      ),
    ).then(() => undefined),
  )
}
