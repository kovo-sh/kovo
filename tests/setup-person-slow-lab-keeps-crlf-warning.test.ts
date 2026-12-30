/**
 * A person runs `kovo setup` without an agent and a background job outlasts one call: setup keeps polling and prints no
 * "still running" answer. What it found out only once on the way (CRLF scripts with their git fix, what a lab restore said)
 * is in the answer it does print, once. Hermetic: the real CLI over the shared setup harness.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { harness } from './helpers/cli-setup-harness.ts'

const jobModule = '../packages/cli/src/background-job.mjs'
const { publishJob } = await import(jobModule)
const identityModule = '../packages/cli/src/process-identity.mjs'
const { identityOf } = await import(identityModule)

const CRLF = /1 script\(s\) in the app folder have Windows \(CRLF\) line endings/g
const GIT_FIX = /Restore the scripts' committed line endings .*git .*rm --cached -q.*bin\/start/g
const REFILLED = { code: 'lab_data_refilled', message: 'Its seed ran again.' }
const count = (text: string, pattern: RegExp) => [...text.matchAll(pattern)].length

/** A setup whose jobs named `slow` end only after `polls` waits of 20 seconds. One call waits for two of them. */
function slowSetup(t: TestContext, slow: (task: { kind: string }) => boolean, polls = 30) {
  const h = harness(t)
  const { spawnJob } = h.setup
  let clock = Date.now()
  let waits = 0
  let end: (() => Promise<unknown>) | null = null
  const setup = {
    ask: async () => '1',
    spawnJob:
      (ctx: unknown, deps: unknown) =>
      async (home: string, name: string, task: { kind: string }, startedAt: number) => {
        const run = () => spawnJob(ctx, deps)(home, name, task, startedAt)
        if (!slow(task)) return run()
        waits = 0
        end = run
        // As a real job records it. Without one, a job older than the computer's uptime counts as crashed, and this clock
        // runs ahead of a computer that has just started (a CI runner).
        const identity = identityOf(process.pid)
        const owner = { schema: 'kovo.job/v1', pid: process.pid, identity, task, startedAt }
        const progress = { step: 1, total: null, label: 'building' }
        publishJob(home, name, { ...owner, kind: 'running', progress })
        return process.pid
      },
  }
  const time = {
    now: () => clock,
    sleep: async () => {
      clock += 20_000
      waits += 1
      if (waits === polls) await end?.()
      assert.ok(waits < 100, 'it waits for nothing')
    },
  }
  const cli = (args: string[], more: Record<string, unknown> = {}) =>
    h.cli(args, { ...time, setup: { ...setup, ...more } })
  return { ...h, cli }
}

const isBoot = (task: { kind: string }) => task.kind === 'lab_boot'
const crlfScripts = async () => ['bin/start']

test('the CRLF warning and its git fix are printed once when the lab outlasts a call', async t => {
  for (const polls of [1, 30, 70]) {
    const out = await slowSetup(t, isBoot, polls).cli(['setup'], { crlfScripts })
    const text = `${out.stdout}${out.stderr}`
    assert.equal(out.code, 0, text)
    assert.equal(count(text, CRLF), 1, `${polls} polls: ${text}`)
    assert.equal(count(text, GIT_FIX), 1, `${polls} polls: ${text}`)
  }
})

test('they are there too when the slow lab fails', async t => {
  const labBoot = async () => ({ kind: 'error', reason: 'web exited with code 127', fixes: [] })
  const out = await slowSetup(t, isBoot).cli(['setup'], { crlfScripts, labBoot })
  assert.notEqual(out.code, 0)
  assert.match(out.stderr, /web exited with code 127/)
  assert.equal(count(out.stderr, CRLF), 1, out.stderr)
  assert.equal(count(out.stderr, GIT_FIX), 1, out.stderr)
})

test('without CRLF scripts a slow lab prints no such warning', async t => {
  const out = await slowSetup(t, isBoot).cli(['setup'])
  assert.equal(out.code, 0, out.stderr)
  assert.doesNotMatch(`${out.stdout}${out.stderr}`, /CRLF|line endings/)
})

test('an agent gets the warning with the answer that the lab still boots, and not again', async t => {
  const h = slowSetup(t, isBoot, 3)
  const args = ['setup', '--json', '--skip-model-key', '--app-current']
  const first = await h.cli(args, { crlfScripts })
  assert.equal(first.data.next.kind, 'running', first.stdout)
  const codes = (out: typeof first) => out.envelope?.warnings.map(({ code }) => code)
  assert.deepEqual(codes(first), ['crlf_scripts'])
  const second = await h.cli(['setup', '--json'], { crlfScripts })
  assert.equal(second.data.complete, true, second.stdout)
  assert.deepEqual(codes(second), [])
})

test('what a lab said is kept while setup waits for a later job', async t => {
  // The scan worker check, right after the lab booted, needs the Docker engine started again: that job is the slow one.
  let limitsOff = false
  let checks = 0
  const h = slowSetup(t, task => limitsOff && task.kind === 'runtime')
  const labBoot = async () => ({
    ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', services: [] },
    ...{ blockedHosts: [], baseImageRegistries: [], vendors: [], warnings: [REFILLED] },
    buildHosts: { kind: 'not_built' },
  })
  const scanWorkerReady = async () => {
    checks += 1
    limitsOff = checks === 1
    return limitsOff ? { kind: 'limits_off', reason: 'no CPU' } : { kind: 'started' }
  }
  const out = await h.cli(['setup', '--runtime', 'native'], { labBoot, scanWorkerReady })
  const text = `${out.stdout}${out.stderr}`
  assert.equal(out.code, 0, text)
  assert.equal(checks, 2, 'a later call checked again')
  assert.equal(count(text, /Its seed ran again\./g), 1, text)
})
