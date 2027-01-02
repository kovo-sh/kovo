/**
 * `listThenInspect`: an engine refuses a whole `inspect` when one listed container is gone. Only a container that a newer
 * listing no longer holds is left out; one still listed, a protected one and any other fault never are. The engine is
 * scripted at the `DbPlantExecutor` boundary.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { attachUnresolvedFinding } from '../src/server/runtime/lab/lab-attach-unresolved.ts'
import {
  inspectEngineContainers,
  listThenInspect,
} from '../src/server/runtime/lab/lab-engine-list.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const [APP, PASSING, LATE] = ['a', 'b', 'c'].map(c => c.repeat(64)) as [string, string, string]

/** `ps` answers `listings` in turn (the last one repeats); an `inspect` naming a container without a doc is refused whole. */
function engine(
  listings: readonly (readonly string[])[],
  docs: Readonly<Record<string, string>>,
  fault = (id: string) => `Error: No such container: ${id}`,
) {
  let at = 0
  const calls: string[] = []
  const exec: DbPlantExecutor = {
    run: async argv => {
      calls.push(argv[0] ?? '')
      if (argv[0] === 'ps') return (listings[Math.min(at++, listings.length - 1)] ?? []).join('\n')
      const ids = argv.slice(5)
      const missing = ids.find(id => docs[id] === undefined)
      if (missing !== undefined) throw new Error(fault(missing))
      return ids.map(id => docs[id]).join('\n')
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, calls }
}
const signal = () => AbortSignal.timeout(5_000)
const inspectAll = ({ exec }: ReturnType<typeof engine>) =>
  inspectEngineContainers(exec, 'any', '{{json .}}', signal())

test('one listing and one inspect while nothing goes', async () => {
  const e = engine([[APP, LATE]], { [APP]: 'app', [LATE]: 'late' })
  assert.deepEqual(await inspectAll(e), ['app', 'late'])
  assert.deepEqual(e.calls, ['ps', 'inspect'])
  assert.deepEqual(await inspectAll(engine([[]], {})), [])
})

test('a container gone before or after the second listing is left out once no listing holds it', async () => {
  const docs = { [APP]: 'app' }
  assert.deepEqual(await inspectAll(engine([[PASSING, APP], [APP]], docs)), ['app'])
  assert.deepEqual(await inspectAll(engine([[PASSING, APP], [PASSING, APP], [APP]], docs)), ['app'])
})

test('one container gone among many costs a few engine calls, never one per container', async () => {
  const ids = Array.from({ length: 128 }, (_, i) => i.toString(16).padStart(64, '0'))
  const [first = '', ...rest] = ids
  const docs = Object.fromEntries(rest.map(id => [id, `doc ${id}`]))
  const kept = rest.map(id => `doc ${id}`)
  const relisted = engine([ids, rest], docs)
  assert.deepEqual(await inspectAll(relisted), kept)
  assert.deepEqual(relisted.calls, ['ps', 'inspect', 'ps', 'inspect'])
  // Gone only after the second listing: found by halving, and every other one is read once, in listing order.
  const late = engine([ids, ids, rest], docs)
  assert.deepEqual(await inspectAll(late), kept)
  assert.equal(late.calls.filter(c => c === 'inspect').length, 2 + 2 * Math.log2(ids.length))
  assert.ok(!kept.includes(`doc ${first}`))
})

test('one still listed, or any other fault, rejects', async () => {
  const docs = { [APP]: 'app' }
  await assert.rejects(inspectAll(engine([[PASSING, APP]], docs)), /listed container b+: .*No such/)
  const down = engine([[PASSING, APP], [APP]], docs, () => 'Cannot connect to the daemon')
  await assert.rejects(inspectAll(down), /Cannot connect/)
  assert.deepEqual(down.calls, ['ps', 'inspect'], 'no second look')
})

test('a protected container, or one replaced under its name, is unsettled and never left out', async () => {
  const listings = [
    [
      { id: PASSING, name: 'db' },
      { id: APP, name: 'web' },
    ],
    [{ id: LATE, name: 'web' }],
  ]
  const ask = (isProtected: (id: string) => boolean) => {
    let at = 0
    return listThenInspect<string>({
      list: async () => listings[Math.min(at++, 1)] ?? [],
      select: listed => listed.map(({ id }) => id),
      inspect: ids => Promise.reject(new Error(`no such container ${ids[0]}`)),
      afterRefusal: 'same_listing',
      isProtected,
      signal: signal(),
    })
  }
  const unsettled = async (isProtected: (id: string) => boolean) => [
    ...(await ask(isProtected)).unsettled.keys(),
  ]
  assert.deepEqual(await unsettled(() => false), [APP], 'its name is still listed')
  assert.deepEqual(await unsettled(id => id === PASSING), [PASSING, APP])
})

test("why an origin is unresolved outlasts somebody else's container", async () => {
  const PortBindings = { '80/tcp': [{ HostIp: '127.0.0.1', HostPort: '3000' }] }
  const doc = JSON.stringify({ Name: '/app-a', HostConfig: { PortBindings } })
  const { exec } = engine([[PASSING, APP], [APP]], { [APP]: doc })
  const origin = 'http://127.0.0.1:3000'
  const finding = await attachUnresolvedFinding(exec, origin, signal())
  assert.match(finding.detail, /\/app-a may hold/)
})
