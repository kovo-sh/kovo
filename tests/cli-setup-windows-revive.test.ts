/**
 * `kovo setup` reviving a finished Windows setup whose engine broke (hermetic: recorded fakes, jobs inline, temp
 * homes): a healthy server does not prove the engine, so the revive goes through the background start job and
 * answers env_missing with a real retry command instead of starting the engine in the foreground (and throwing a
 * command-less error); the resume window shows the step header and keeps its 2-space margin on the final lines.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { harness } from './helpers/cli-setup-harness.ts'

const ENGINE_DOWN =
  'The Docker engine in the Kovo WSL distro did not start. dockerd did not become ready within 60s'

/** A finished Windows setup (lab booted), then an engine that no longer starts while the server still answers. */
async function brokenAfterReady(t: TestContext) {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  h.calls.length = 0
  const ensures: string[] = []
  Object.assign(h.setup, {
    runtime: () => ({
      ensureRunning: async () => {
        ensures.push('ensure_running')
        return {
          kind: 'blocked',
          reason: ENGINE_DOWN,
          remediation: [{ title: 'Retry Kovo setup', command: 'kovo setup --json' }],
        }
      },
    }),
    checkHealth: async () => ({ ok: true, status: 200 }),
    labLive: async () =>
      assert.fail('the lab is never probed through an engine the start job did not bring up'),
  })
  return { h, ensures }
}

test('a revive with a broken engine answers env_missing from the start job with a real retry command', async t => {
  const { h, ensures } = await brokenAfterReady(t)
  const revived = await h.cli(['setup', '--json'])
  assert.equal(revived.envelope!.status, 'env_missing')
  assert.equal(revived.code, 4)
  assert.match(revived.data.message, /^The Docker engine in the Kovo WSL distro did not start\./)
  const commands = revived.envelope!.remediation.map(r => r.command)
  assert.ok(commands.length > 0)
  assert.ok(
    commands.every(c => c === 'kovo setup --json'),
    JSON.stringify(commands),
  )
  assert.deepEqual(ensures, ['ensure_running'], 'the engine is started once, by the start job')
  assert.ok(!h.calls.includes('start'), 'the stack is not started on a broken engine')
})

test('the resume window prints the revived step header and keeps the final lines in its margin', async t => {
  const { h } = await brokenAfterReady(t)
  const window = await h.cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  assert.equal(window.code, 4)
  const lines = window.stderr.split('\n').filter(Boolean)
  const header = lines.findIndex(l => l.startsWith('  [3/7] Starting Kovo'))
  const failure = lines.findIndex(l =>
    l.startsWith('  The Docker engine in the Kovo WSL distro did not start.'),
  )
  assert.ok(header >= 0, window.stderr)
  assert.ok(failure > header, window.stderr)
  assert.ok(
    lines.every(l => l.startsWith('  ')),
    `no flush-left line:\n${window.stderr}`,
  )
  assert.deepEqual(
    h.toasts.map(t => t.title),
    ['Kovo setup stopped'],
  )
})
