/**
 * The private copies a server leaves that is killed: the next one that starts has their gate remove them, and nothing that
 * another process still holds. The servers are real processes, the gate is the small one of
 * `helpers/fake-lab-copy-gate.ts`; the same with real containers: `installed-lab-copies-*docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import { askLabCopyGate } from '../src/server/runtime/lab/lab-copy-gate-client.ts'
import { removeLeftLabCopies } from '../src/server/runtime/lab/lab-copy-ledger.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import type { FakeGate } from './helpers/fake-lab-copy-gate.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const HOLDER = join(import.meta.dirname, 'helpers/lab-copy-holder.ts')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'left-copies-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A server process that holds frozen data and one copy of it. */
async function holder(t: TestContext, gate: FakeGate, stateDir: string) {
  const args = [HOLDER, JSON.stringify(gate.at), stateDir]
  const { child } = spawnDisposable(t, process.execPath, args, {
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  assert.ok(child.stdout !== null)
  const before = gate.held()
  assert.equal(String((await once(child.stdout, 'data'))[0]), 'attested\n')
  const holds = gate.held().filter(id => !before.includes(id))
  assert.equal(holds.length, 2)
  const kill = async (): Promise<void> => {
    const gone = once(child, 'exit')
    child.kill('SIGKILL')
    await gone
  }
  return { holds, kill }
}

const ledgers = (stateDir: string): string[] => readdirSync(join(stateDir, 'lab-copies'))

test('a server that starts has the copies of a killed one removed, and none of one that runs', async t => {
  const stateDir = scratch(t)
  const gate = await fakeLabCopyGate(t)
  const dead = await holder(t, gate, stateDir)
  const alive = await holder(t, gate, stateDir)
  await dead.kill()
  assert.deepEqual(gate.held().toSorted(), [...dead.holds, ...alive.holds].toSorted())

  const { arrived, go } = gate.hold('remove')
  const docker = async () => ''
  const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir, env: {} })
  await runner.recoverOnStartup()
  // The start is over while the gate is still at it.
  await arrived
  go()
  // Requests take turns: this one is answered after the removal.
  const unknown = { kind: 'remove', what: { kind: 'frozen', frozen: 'ab'.repeat(16) } } as never
  await askLabCopyGate(gate.at.gate, unknown, new AbortController().signal, () => {})
  assert.deepEqual(gate.held().toSorted(), [...alive.holds].toSorted())

  await alive.kill()
  await removeLeftLabCopies(stateDir)
  assert.deepEqual(gate.held(), [])
  assert.deepEqual(ledgers(stateDir), [])
})

test('what the gate could not remove is asked for again at the next start', async t => {
  const { mock } = t.mock.method(console, 'warn', () => {})
  const stateDir = scratch(t)
  const gate = await fakeLabCopyGate(t)
  const { kill } = await holder(t, gate, stateDir)
  await kill()
  gate.refuse('remove', 'engine_error')
  await removeLeftLabCopies(stateDir)
  assert.equal(gate.held().length, 2)
  assert.match(String(mock.calls[0]?.arguments[0]), /still there: The fake says engine_error/)

  gate.garble('remove', 'no answer')
  await removeLeftLabCopies(stateDir)
  assert.notDeepEqual(ledgers(stateDir), [], 'nobody knows whether it is gone')
  await removeLeftLabCopies(stateDir)
  assert.deepEqual([gate.held(), ledgers(stateDir)], [[], []])
})

test('a ledger that is none stops nothing, and stays', async t => {
  const { mock } = t.mock.method(console, 'warn', () => {})
  const stateDir = scratch(t)
  await removeLeftLabCopies(stateDir)
  const gate = await fakeLabCopyGate(t)
  const { kill } = await holder(t, gate, stateDir)
  await kill()
  // By name before the real one and after it.
  const damaged = ['-', '~'].map(name => `${name}damaged.json`)
  for (const name of damaged) writeFileSync(join(stateDir, 'lab-copies', name), '[{"gate":"')
  await removeLeftLabCopies(stateDir)
  assert.deepEqual(gate.held(), [])
  assert.equal(mock.callCount(), 2, 'one word for each damaged one')
  assert.deepEqual(gate.asked.slice(2), ['remove:frozen'])
  assert.deepEqual(
    ledgers(stateDir).filter(name => name.endsWith('.json')),
    damaged,
  )
})

test('two servers that start at once have it removed once', async t => {
  const stateDir = scratch(t)
  const gate = await fakeLabCopyGate(t)
  const { kill } = await holder(t, gate, stateDir)
  await kill()
  await Promise.all([removeLeftLabCopies(stateDir), removeLeftLabCopies(stateDir)])
  assert.deepEqual(gate.asked.slice(2), ['remove:frozen'])
  assert.deepEqual([gate.held(), ledgers(stateDir)], [[], []])
})
