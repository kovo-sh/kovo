/**
 * The order of events in one SQLite port's client search (`createSqlClient`): one read probes while others wait, and
 * what a read finds when it arrives, wakes or ends around the moment the search settles. The engine is scripted: every
 * exec stays open until the test answers it, so each order is exact. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { it } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { createSqlClient } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const live = (): AbortSignal => new AbortController().signal
const CLI_PROBE = 'sqlite3 -version'
const PYTHON_PROBE = 'python3 import sqlite3'

/** A client over an engine whose execs are named `<client> <last argument>` and answered by the test. */
function scripted() {
  const open: { readonly name: string; readonly answer: PromiseWithResolvers<string> }[] = []
  const client = createSqlClient(
    { engine: 'sqlite', container: 'app-a', file: '/data/a.db' },
    {
      run: argv => {
        const answer = Promise.withResolvers<string>()
        open.push({ name: `${argv[2]} ${argv.at(-1)}`, answer })
        return answer.promise
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  )
  /** The execs still open once nothing more can happen without an answer. */
  const running = async (): Promise<string[]> => {
    await turn()
    return open.map(e => e.name)
  }
  const take = async (name: string): Promise<PromiseWithResolvers<string>> => {
    const at = (await running()).indexOf(name)
    assert.ok(at >= 0, `${name} is not running: ${open.map(e => e.name).join(', ')}`)
    return open.splice(at, 1)[0]!.answer
  }
  return {
    client,
    read: (sql: string, signal = live()) => client.run(sql, 'read', signal),
    running,
    answer: async (name: string, out: string) => (await take(name)).resolve(out),
    fail: async (name: string) => (await take(name)).reject(new Error(`${name} failed`)),
  }
}

it('after an aborted probe exactly one waiter probes next; its success lets the others run', async () => {
  const e = scripted()
  const caller = new AbortController()
  const first = assert.rejects(e.read('first', caller.signal), /caller left/)
  const others = ['second', 'third', 'fourth'].map(sql => e.read(sql))
  assert.deepEqual(await e.running(), ['sqlite3 first'])
  caller.abort(new Error('caller left'))
  await e.fail('sqlite3 first')
  await first
  assert.deepEqual(await e.running(), ['sqlite3 second'], 'no ladder probe, one new prober')
  await e.answer('sqlite3 second', '2')
  assert.deepEqual(await e.running(), ['sqlite3 third', 'sqlite3 fourth'])
  await e.answer('sqlite3 third', '3')
  await e.answer('sqlite3 fourth', '4')
  assert.deepEqual(await Promise.all(others), ['2', '3', '4'])
})

it('a probe that finds no client leaves the search open: the next waiter probes again', async () => {
  const e = scripted()
  const first = assert.rejects(e.read('first'), /sqlite3 first failed/)
  const second = e.read('second')
  await e.fail('sqlite3 first')
  await e.fail(CLI_PROBE)
  await e.fail(PYTHON_PROBE)
  // The node and helper rungs are named by their own argv; whatever is asked next is refused too.
  for (let [next] = await e.running(); next !== 'sqlite3 second'; [next] = await e.running())
    await e.fail(next!)
  await first
  await e.answer('sqlite3 second', '2')
  assert.equal(await second, '2')
})

it('while the probe replays on its new client, a new read runs at once and an earlier waiter still waits', async () => {
  const e = scripted()
  const first = e.read('first')
  const waiter = e.read('waiter')
  await e.fail('sqlite3 first')
  await e.fail(CLI_PROBE)
  await e.answer(PYTHON_PROBE, '')
  assert.deepEqual(await e.running(), ['python3 first'])
  const newcomer = e.read('newcomer')
  assert.deepEqual(await e.running(), ['python3 first', 'python3 newcomer'])
  await e.answer('python3 first', '1')
  await e.answer('python3 waiter', 'w')
  await e.answer('python3 newcomer', 'n')
  assert.deepEqual(await Promise.all([first, waiter, newcomer]), ['1', 'w', 'n'])
})

it('on a proven CLI each failed read searches for itself, and a late CLI success does not undo the result', async () => {
  const e = scripted()
  const proof = e.read('proof')
  await e.answer('sqlite3 proof', 'ok')
  await proof
  const [a, b, slow] = [e.read('a'), e.read('b'), e.read('slow')]
  await e.fail('sqlite3 a')
  await e.fail('sqlite3 b')
  assert.deepEqual(await e.running(), ['sqlite3 slow', CLI_PROBE, CLI_PROBE])
  for (const sql of ['a', 'b']) {
    await e.fail(CLI_PROBE)
    await e.answer(PYTHON_PROBE, '')
    await e.answer(`python3 ${sql}`, sql)
  }
  await e.answer('sqlite3 slow', 'slow')
  assert.deepEqual(await Promise.all([a, b, slow]), ['a', 'b', 'slow'])
  const later = e.read('later')
  await e.answer('python3 later', 'later')
  assert.equal(await later, 'later')
})

it('a snapshot asked for during the probe waits for it, then opens on the client it found', async () => {
  const e = scripted()
  const first = assert.rejects(e.read('first'), /sqlite3 first failed/)
  const snapshot = e.client.readSnapshot(live(), run => run('in snapshot', 'read', live()))
  assert.deepEqual(await e.running(), ['sqlite3 first'])
  await e.fail('sqlite3 first')
  await e.answer(CLI_PROBE, '3.50')
  await first
  await e.answer('sqlite3 SELECT 1', '1')
  await e.answer('sqlite3 in snapshot', 's')
  assert.equal(await snapshot, 's')
})
