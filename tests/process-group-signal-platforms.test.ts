/**
 * What the refusals of `kill` mean for one process and for a process group, on Linux and on macOS. macOS answers `EPERM`
 * for a group whose members have all finished but are not collected yet, so there it means that the group is gone.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { test } from 'node:test'
import { deliverSignal, signalGroupOrThrow } from '../scripts/lib/process-group-reaper.mts'

const PID = 31337

/** A computer whose `kill` answers with `code` (null: it sends the signal). */
function computer(platform: NodeJS.Platform, code: string | null) {
  const error = Object.assign(new Error(`kill ${code}`), { code })
  const asked: [number, NodeJS.Signals | 0][] = []
  const kill = (target: number, signal: NodeJS.Signals | 0): void => {
    asked.push([target, signal])
    if (code !== null) throw error
  }
  return { host: { platform, kill }, error, asked }
}

const ANSWERS = [
  { platform: 'linux', code: null, single: 'sent', group: 'sent' },
  { platform: 'linux', code: 'ESRCH', single: 'gone', group: 'gone' },
  { platform: 'linux', code: 'EPERM', single: 'denied', group: 'denied' },
  { platform: 'linux', code: 'EINVAL', single: 'throws', group: 'throws' },
  { platform: 'darwin', code: null, single: 'sent', group: 'sent' },
  { platform: 'darwin', code: 'ESRCH', single: 'gone', group: 'gone' },
  { platform: 'darwin', code: 'EPERM', single: 'denied', group: 'gone' },
  { platform: 'darwin', code: 'EINVAL', single: 'throws', group: 'throws' },
] as const

for (const { platform, code, single, group } of ANSWERS) {
  const answer = code ?? 'no error'
  for (const [what, target, expected] of [
    ['one process', PID, single],
    ['a group', -PID, group],
  ] as const)
    test(`${platform}, ${answer} for ${what}: ${expected}`, () => {
      const { host, error, asked } = computer(platform, code)
      const deliver = () => deliverSignal(target, 'SIGTERM', host)
      if (expected === 'throws') assert.throws(deliver, thrown => thrown === error)
      else assert.equal(deliver(), expected)
      assert.deepEqual(asked, [[target, 'SIGTERM']])
    })

  test(`${platform}, ${answer}: signalGroupOrThrow is true when sent, false when gone, else the original error`, () => {
    const { host, error, asked } = computer(platform, code)
    const send = () => signalGroupOrThrow(PID, 'SIGKILL', host)
    if (group === 'sent' || group === 'gone') assert.equal(send(), group === 'sent')
    else assert.throws(send, thrown => thrown === error)
    assert.deepEqual(asked, [[-PID, 'SIGKILL']])
  })
}

test('a child that never started has no group: nothing is signalled', () => {
  const { host, asked } = computer('linux', null)
  assert.equal(signalGroupOrThrow(undefined, 'SIGKILL', host), false)
  assert.deepEqual(asked, [])
})

test('a real live group is ended and reports sent; after its exit it reports gone', async t => {
  const child = spawn('sleep', ['60'], { detached: true, stdio: 'ignore' })
  t.after(() => void child.kill('SIGKILL'))
  await once(child, 'spawn')
  const exited = once(child, 'exit')
  assert.equal(signalGroupOrThrow(child.pid, 'SIGKILL'), true)
  assert.deepEqual(await exited, [null, 'SIGKILL'])
  assert.equal(signalGroupOrThrow(child.pid, 'SIGKILL'), false)
})
