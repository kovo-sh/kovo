/**
 * A container suite that main has broken, over the real lanes, the real suite runner and its real node:test run on a
 * simulated pool of two nodes (`merge-batch-known-red-container.test.ts` has the rule itself).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { BaseAnswer, CaseEnds } from '../scripts/lib/merge-batch-known-red-container.mts'
import { BOTH, git as gitIn, inTurn, lib, sandbox } from './helpers/docker-suite-rig.ts'
import { fakeTool } from './helpers/fake-tool.ts'
import { FAILS, macRig } from './helpers/mac-docker-rig.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const SUITE = 'tests/boxes-docker.test.ts'
const OTHER = 'tests/other-docker.test.ts'
const TWO = ['boxes > mounts the data', 'boxes > keeps the data']
/** Each case ended once. */
const ends = (failed: readonly string[], passed: readonly string[] = []): readonly CaseEnds[] => [
  ...failed.map(name => ({ name, passed: 0, failed: 1 })),
  ...passed.map(name => ({ name, passed: 1, failed: 0 })),
]
const answered = (failed: readonly string[], passed: readonly string[] = []): BaseAnswer => ({
  ...{ kind: 'answered', cases: ends(failed, passed) },
})

/** What a run of the suite prints at its end. */
const names = (...cases: string[]) =>
  `echo 'suite failed cases: ${JSON.stringify(ends(cases))}' >&2; exit 1`

/** A repository whose main holds SUITE and whose tip changes it, on the pool of two nodes. */
function rig(
  t: TestContext,
  text: string,
  cmd: (dir: string) => string,
  suites: readonly string[] = [SUITE],
) {
  const s = sandbox(t, 1)
  const { dir, local } = s
  mkdirSync(join(local, 'tests'))
  mkdirSync(join(dir, 'tmp'), { recursive: true })
  const commit = (body: string) => {
    for (const suite of suites) writeFileSync(join(local, suite), body)
    gitIn(local, 'add', '-A')
    gitIn(local, 'commit', '-qm', 'suite')
    return gitIn(local, 'rev-parse', 'HEAD')
  }
  const [baseSha, tipSha] = [commit(text), commit(`${text}// changed\n`)]
  const bin = join(dir, 'docker-bin')
  mkdirSync(bin)
  const { env } = s.suiteRun(BOTH, cmd(dir))
  /** `body` computes `got` in a process of its own. */
  const ask = async (docker: string, body: string, over: NodeJS.ProcessEnv = {}) => {
    fakeTool(join(bin, 'docker'), docker)
    const driver = join(dir, 'driver.mts')
    writeFileSync(
      driver,
      `const known = await import(${JSON.stringify(lib('merge-batch-known-red-container.mts'))})
const { runLandingChecks } = await import(${JSON.stringify(lib('merge-batch-landing.mts'))})
const at = ${JSON.stringify({ repo: local, baseSha, tipSha })}
const req = { ...at, refs: [], integration: false, stateDir: ${JSON.stringify(join(dir, 'gate'))}, stop: null }
let ticks = 0
const beat = setInterval(() => void (ticks += 1), 5)
const got = await (${body})
clearInterval(beat)
process.stdout.write(JSON.stringify({ got, ticks }))
`,
    )
    const r = await spawnAsync(t, process.execPath, [driver], {
      ...{ cwd: local, signal: t.signal },
      env: { ...env, PATH: `${bin}:${process.env.PATH}`, ...over },
    })
    assert.equal(r.status, 0, r.stderr)
    const { got, ticks } = JSON.parse(r.stdout) as { got: unknown; ticks: number }
    assert.ok(ticks > 5, `the asking process was blocked: ${ticks} ticks`)
    return { got, stderr: r.stderr, runs: r.stderr.match(/^POST_JOB_OFFLOAD host=/gm)?.length }
  }
  return { ask, baseSha, tipSha }
}
/** In two parts: a file that holds the whole tag is a container suite itself for the landing step, which then asks for image `x`. */
const TAG = ['@landing', 'docker-images x'].join('-')
const TAGGED = `/**\n * ${TAG}\n */\n`
const NO_DAEMON = 'exit 1\n'
const onBase = `known.suiteInChild({ ...at, sha: at.baseSha, suite: '${SUITE}' }, new AbortController().signal)`

test('the real lanes and suite runner on a pool of two nodes', { concurrency: 2 }, async t => {
  await Promise.all([
    t.test('a failed landing check has the cases of both runs', async t => {
      const r = rig(t, TAGGED, inTurn(names('a', 'b > c'), names('b > c')))
      const { got } = await r.ask(NO_DAEMON, 'runLandingChecks(req)')
      const { fault, suites } = got as { fault: string; suites: unknown }
      const record = { suite: SUITE, end: 'failed', runs: [ends(['a', 'b > c']), ends(['b > c'])] }
      assert.deepEqual(
        [fault, suites],
        ['lane', { failed: [SUITE], records: [record], whole: true }],
      )
    }),
    t.test('the base answers with the cases that failed in both runs', async t => {
      const r = rig(t, TAGGED, inTurn(names('a', 'b > c'), names('b > c')))
      const { got, stderr } = await r.ask(NO_DAEMON, onBase)
      assert.deepEqual(got, answered(['b > c']), stderr)
      assert.match(stderr, / caller=landing suite=/)
    }),
    t.test('a run on the base without named cases is no result', async t => {
      const r = rig(t, TAGGED, inTurn(names('a'), 'exit 1'))
      const { got, stderr } = await r.ask(NO_DAEMON, onBase)
      assert.equal((got as BaseAnswer).kind, 'no_result', stderr)
    }),
    t.test('the whole check: red on tip and base, and the suite does not run again', async t => {
      const r = rig(t, TAGGED, () => names(...TWO))
      const { got, runs, stderr } = await r.ask(
        NO_DAEMON,
        `known.withKnownRed(runLandingChecks, known.createAskBase(known.suiteInChild), () => {})(req)`,
      )
      const { fault, known } = got as { fault: string; known: unknown }
      assert.deepEqual([fault, known], ['known_red', [{ suite: SUITE, cases: TWO }]], stderr)
      assert.equal(runs, 4, 'two runs on the tip and two on the base')
    }),
    t.test(
      'three broken suites: one check, each suite once, and the base asked beside them',
      async t => {
        const suites = ['a', 'b', 'slow'].map(name => `tests/${name}-docker.test.ts`)
        // Each waits for what must run beside it, or its second case fails: on the tip the slow suite for the questions about the
        // other two, and on the base those two for the question about the slow one.
        const text = `${TAGGED}import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { basename } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
const file = new URL(import.meta.url).pathname
const side = readFileSync(file, 'utf8').endsWith('// changed\\n') ? 'tip' : 'base'
const name = basename(file).split('-')[0]
const seen = at => process.env.HOME + '/seen-' + at
writeFileSync(seen(side + '-' + name), '')
const beside = { 'tip-slow': ['base-a', 'base-b'], 'base-a': ['base-slow'], 'base-b': ['base-slow'] }
test('main has broken this one', () => assert.equal(1, 2))
test('runs beside the others', async () => {
  for (const at of beside[side + '-' + name] ?? [])
    for (let i = 0; !existsSync(seen(at)); i += 1) {
      assert.ok(i < 600, at + ' did not run beside ' + side + '-' + name)
      await delay(50)
    }
})
`
        const r = rig(t, text, () => 'unused', suites)
        const { got, runs, stderr } = await r.ask(
          'case "$PWD" in *kovo-merge-batch-landing-*) exit 1 ;; esac\nexit 0\n',
          `(async () => {
  let checks = 0
  const check = (...a) => ((checks += 1), runLandingChecks(...a))
  const end = await known.withKnownRed(check, known.createAskBase(known.suiteInChild), () => {})(req)
  return { end, checks }
})()`,
          { KOVO_MERGE_DOCKER_SUITE_CMD: '' },
        )
        const { end, checks } = got as { end: { fault: string; known: unknown[] }; checks: number }
        assert.equal(end.fault, 'known_red', stderr)
        const cases = ['main has broken this one']
        const bySuite = (end.known as { suite: string }[]).toSorted((x, y) =>
          x.suite.localeCompare(y.suite),
        )
        assert.deepEqual(
          bySuite,
          suites.map(suite => ({ suite, cases })),
        )
        assert.deepEqual(
          [checks, runs],
          [1, 12],
          'two runs of each suite on the tip and on the base',
        )
        assert.doesNotMatch(stderr, /; stopping /)
      },
    ),
    t.test('the real node:test run names its cases with their parents', async t => {
      const r = rig(
        t,
        `${TAGGED}import assert from 'node:assert/strict'
import { existsSync, writeFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'
const seen = process.env.HOME + '/seen'
describe('böxes', () => {
  it('keeps KOVO_DATA_DIR', () => { throw new Error('x') })
  it('works', () => {})
})
test('has the environment of any suite', () => assert.doesNotMatch(JSON.stringify(process.env), /test-reporter/))
test.skip('is skipped', () => {})
test('is still to do', { todo: true }, () => { throw new Error('z') })
test('once', () => { if (!existsSync(seen)) { writeFileSync(seen, ''); throw new Error('y') } })
`,
        () => 'unused',
      )
      const { got, stderr } = await r.ask('exit 0\n', onBase, {
        KOVO_MERGE_DOCKER_SUITE_CMD: '',
      })
      const [works, env] = ['böxes > works', 'has the environment of any suite']
      assert.deepEqual(got, answered(['böxes > keeps KOVO_DATA_DIR'], [works, env]), stderr)
      const both = [...ends(['böxes > keeps KOVO_DATA_DIR'], [works, env]), ...ends(['once'])]
      const said = [...stderr.matchAll(/^suite failed cases: (.*)$/gm)].map(m => m[1]!)
      assert.deepEqual(said.map(s => JSON.parse(s) as unknown)[0], both, stderr)
    }),
    t.test('a suite whose file fails without a case names none', async t => {
      const r = rig(t, `${TAGGED}throw new Error('no case')\n`, () => 'unused')
      const { got, stderr } = await r.ask('exit 0\n', onBase, {
        KOVO_MERGE_DOCKER_SUITE_CMD: '',
      })
      assert.equal((got as BaseAnswer).kind, 'no_result', stderr)
      assert.match(stderr, /^suite failed cases: null$/m)
    }),
  ])
})

test('a suite that has its result on the tip already is not given to the Mac, and the others are', async t => {
  const r = macRig(t, { [SUITE]: FAILS, [OTHER]: FAILS })
  const settledOn = (suites: readonly string[]) => {
    const dir = mkdtempSync(r.at('records-'))
    mkdirSync(join(dir, 'records'))
    writeFileSync(join(dir, 'settled-suites'), suites.map(s => `${s}\n`).join(''))
    return { KOVO_DOCKER_SUITE_RECORDS: dir }
  }
  const one = await r.lane('landing', 'exit 0', settledOn([SUITE])).end
  assert.deepEqual([one.status, one.linuxSuites, one.group.length], [0, [OTHER], 1], one.stderr)
  assert.match(one.group[0]!, / failed_to_linux=1 /)
  const none = await r.lane('landing', 'exit 0', settledOn([SUITE, OTHER])).end
  assert.deepEqual([none.status, none.linuxSuites, none.group], [0, [], []], none.stderr)
})
