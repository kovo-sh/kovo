/**
 * The container that publishes an attached origin is found by a host-wide listing and one `inspect` of all of it. A
 * container of anybody else on the host may be removed in between: that says nothing about the origin's own.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveAttachContainersByOrigin } from '../src/server/runtime/lab/target-log-reader.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const [APP, PASSING] = ['a'.repeat(64), '0f4f'.repeat(16)]
const ORIGIN = 'http://127.0.0.1:3000'
const DOC = JSON.stringify([
  APP,
  { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '3000' }] },
  { 'com.docker.compose.project': 'shop' },
])
const GONE = `Docker command failed (inspect): Error response from daemon: no container with name or ID "${PASSING}" found: no such container`

/** An engine whose listing still holds `gone`, removed before any `inspect` of it. */
const engine = (listed: readonly string[], gone: readonly string[], fault = GONE) => {
  let left = listed
  const run = async (argv: readonly string[]): Promise<string> => {
    if (argv[0] === 'ps') {
      const out = left.join('\n')
      left = left.filter(id => !gone.includes(id))
      return out
    }
    if (argv.some(arg => gone.includes(arg))) throw new Error(fault)
    return argv.includes(APP) ? DOC : ''
  }
  return {
    run,
    listSqliteFiles: noSqliteSearch,
    readSession: { kind: 'startup_one_shot' },
  } as unknown as DbPlantExecutor
}
const resolve = (exec: DbPlantExecutor) =>
  resolveAttachContainersByOrigin(exec, ORIGIN, AbortSignal.timeout(5_000))
const FOUND = { kind: 'resolved', server: APP, project: 'shop' }

test('control: the origin is found when nothing else changes', async () => {
  assert.deepEqual(await resolve(engine([APP], [])), FOUND)
})
test("somebody else's container removed after the listing does not hide the origin", async () => {
  assert.deepEqual(await resolve(engine([PASSING, APP], [PASSING])), FOUND)
})
test("the origin's own container removed after the listing is not found", async () => {
  const out = await resolve(engine([APP], [APP])).catch(() => ({ kind: 'unresolved' }))
  assert.equal(out.kind, 'unresolved')
})
test('any other engine fault still rejects', async () => {
  await assert.rejects(resolve(engine([PASSING, APP], [PASSING], 'Cannot connect to the daemon')))
})
