/**
 * `setup-jobs.mjs` is the entry point of setup's detached jobs, and its siblings hold what callers do with them. A real
 * detached job is polled to its end here (a repo without a lab file: it ends before any engine is asked), and no sibling
 * imports the entry point back.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'

const jobs: any = await import('../packages/cli/src/setup-jobs.mjs' as string)
const poll: any = await import('../packages/cli/src/setup-job-poll.mjs' as string)
const report: any = await import('../packages/cli/src/setup-job-report.mjs' as string)
const revival: any = await import('../packages/cli/src/setup-revival.mjs' as string)
const { createContext }: any = await import('../packages/cli/src/util.mjs' as string)
const SRC = resolve(import.meta.dirname, '../packages/cli/src')

test('a lab job started detached runs from setup-jobs.mjs and hands its end to the poll', async t => {
  const user = mkdtempSync(join(tmpdir(), 'kovo-detached-job-'))
  t.after(() => rmSync(user, { force: true, recursive: true }))
  const [home, repo, bin] = ['.kovo', 'app', 'bin'].map(name => join(user, name))
  for (const dir of [home, repo, bin]) mkdirSync(dir)
  // An empty PATH: the job can start no engine.
  const env = { PATH: bin, HOME: user, KOVO_HOME: home }
  const ctx = createContext({ env, stdout: () => {}, stderr: () => {} })
  const state = { app: null, steps: { lab_boot: { status: 'pending' } } }
  const task = revival.setupLabBoot(home, state, repo)
  const end = await poll.pollLabTask(ctx, home, task, jobs.jobDeps, Date.now() + 30_000, 'agent')
  assert.equal(end.kind, 'finished', JSON.stringify(end))
  assert.equal(end.result.kind, 'lab_file_missing')
  assert.deepEqual(report.labData(end.result), { labFile: { kind: 'missing' } })
  assert.equal(report.labOutcome(end.result, {}, ctx).status, 'lab_file_needed')
})

test('the entry point hands out the very functions of its siblings, and none imports it back', () => {
  for (const [file, module] of Object.entries({
    'setup-job-poll.mjs': poll,
    'setup-job-report.mjs': report,
    'setup-revival.mjs': revival,
  })) {
    for (const [name, value] of Object.entries(module))
      if (name in jobs) assert.equal(jobs[name], value, name)
    assert.doesNotMatch(
      readFileSync(join(SRC, file), 'utf8'),
      /^\s*(?:import|export|\}).*setup-jobs\.mjs/m,
    )
  }
})
