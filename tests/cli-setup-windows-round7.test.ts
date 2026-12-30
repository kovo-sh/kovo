/**
 * `kovo setup` on Windows, round-7 fixes (hermetic: recorded fakes, jobs inline, temp homes): a ready Kovo with an
 * unchanged healthy stack runs no start job on `setup --json` (the engine is proven once, in the foreground, and the
 * lab probe reuses that runtime), and `status --json` while a restart is pending carries the waiting sign-in link.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'

test('setup --json on a ready Kovo with an unchanged healthy stack runs no start job', async t => {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))

  const jobs: string[] = []
  const inline = h.setup.spawnJob
  h.setup.spawnJob = (ctx: unknown, deps: unknown) => {
    const spawn = inline(ctx, deps)
    return async (home: string, name: string, task: unknown, startedAt: number) => {
      jobs.push(name)
      return spawn(home, name, task, startedAt)
    }
  }
  const probed: unknown[] = []
  Object.assign(h.setup, {
    labLive: async (ctx: { stackRuntime?: unknown }) => {
      probed.push(ctx.stackRuntime)
      return { kind: 'live' }
    },
  })
  h.calls.length = 0
  const again = await h.cli(['setup', '--json'])
  assert.equal(again.code, 0, JSON.stringify(again.data))
  assert.match(
    again.data.message,
    /^Kovo is ready\. Next, set up the test accounts and run the first scan/,
  )
  assert.equal(again.data.job, undefined)
  assert.deepEqual(jobs, [], 'no background job for a healthy, unchanged stack')
  assert.deepEqual(h.calls, ['ensure_running'], 'the engine is proven once')
  assert.deepEqual(probed, [h.readyRuntime], 'the lab probe reuses the proven runtime')

  const changed = await h.cli(['setup', '--json'], {
    env: { KOVO_IMAGE: 'ghcr.io/kovo-sh/kovo:other' },
  })
  assert.equal(changed.code, 0, JSON.stringify(changed.data))
  assert.deepEqual(jobs, ['start'], 'a changed stack still goes through the start job')
})

test('status --json while a restart is pending relays the waiting sign-in link', async t => {
  const h = parkedWindows(t)
  const url = 'https://openrouter.ai/auth?fresh=7'
  h.setup.browserSignIn = async () => {
    mkdirSync(join(h.home, 'run'), { recursive: true })
    const waiting = {
      kind: 'waiting',
      pid: process.pid,
      sink: 'stage',
      url,
      expiresAt: Date.now() + 60_000,
    }
    writeFileSync(join(h.home, 'run', 'openrouter-signin.json'), JSON.stringify(waiting))
    return {
      kind: 'needs_human',
      reason: `Sign in to OpenRouter and approve Kovo at ${url}.`,
      action: 'Sign in.',
      url,
    }
  }
  const parked = await h.cli(['setup', '--json', '--app-current'])
  assert.deepEqual([parked.envelope?.status, parked.code], ['needs_human', 0])
  assert.match(
    parked.data.message,
    /^Sign in to OpenRouter and approve Kovo at https:\/\/openrouter\.ai\/auth\?fresh=7\. /,
  )

  const status = await h.cli(['status', '--json'])
  assert.equal(status.code, 0)
  assert.match(
    status.data.message,
    /^Waiting for the OpenRouter sign-in\. Sign in and approve Kovo: https:\/\/openrouter\.ai\/auth\?fresh=7 /,
  )
  assert.equal(status.data.signInUrl, url)
  assert.deepEqual(
    status.envelope!.remediation.map(r => r.command),
    ['kovo setup --restart-now --json', 'kovo setup --restart-later --json'],
  )

  writeFileSync(
    join(h.home, 'run', 'openrouter-signin.json'),
    JSON.stringify({
      kind: 'waiting',
      pid: process.pid,
      sink: 'stage',
      url,
      expiresAt: Date.now() - 1,
    }),
  )
  const expired = await h.cli(['status', '--json'])
  assert.doesNotMatch(expired.data.message, /fresh=7/, 'an expired link is never relayed')
  assert.equal(expired.data.signInUrl, undefined)
})
