/** Whether a lab container ran through a restart, told from the two forms in which Docker prints its id. */
import assert from 'node:assert/strict'
import test from 'node:test'
import { containerStops, ranThrough } from '../packages/cli/src/lab-boot-diagnostics.mjs'

const NEVER = '0001-01-01T00:00:00Z'
const RAN = 'a1b2c3d4e5f6'.padEnd(64, '7')
const STOPPED = 'b1b2c3d4e5f6'.padEnd(64, '7')
const REPLACEMENT = 'c1b2c3d4e5f6'.padEnd(64, '7')
const short = id => id.slice(0, 12)

test('a container that never stopped is known by its short and its full id; a stopped or a new one did not run through', async () => {
  const ok = stdout => ({ code: 0, stdout, stderr: '' })
  const engine = {
    docker: async args =>
      args[0] === 'ps'
        ? ok(`${short(RAN)}\n${short(STOPPED)}\n`)
        : ok(`${RAN} emulate false 0 ${NEVER}\n${STOPPED} web false 0 2026-01-02T00:00:00Z\n`),
  }
  const before = await containerStops(engine, 'kovo-lab-app-a')
  for (const form of [short, id => id]) {
    assert.equal(ranThrough(before, form(RAN)), true)
    assert.equal(ranThrough(before, form(STOPPED)), false)
    assert.equal(ranThrough(before, form(REPLACEMENT)), false)
  }
  assert.equal(ranThrough({ kind: 'unknown', reason: 'no engine' }, short(RAN)), false)
})
