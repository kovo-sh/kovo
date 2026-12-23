/**
 * `otherContainerMounts` across an engine whose running set changes between `ps` and `inspect`: an unrelated container
 * that exited is skipped, one still running that cannot be inspected keeps the result `unattested`. The engine is a
 * scripted `docker` CLI at the `DbPlantExecutor` wire boundary (each `ps` answers the next listed running set).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { otherContainerMounts } from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const idOf = (name: string): string =>
  name
    .replace(/[^a-f0-9]/g, 'a')
    .padEnd(64, '0')
    .slice(0, 64)
const PRIMARY = { name: 'app-a-db-1', id: idOf('primary') }
const VANISHED = idOf('fade')
const SIBLING = idOf('b1b')
const BROKEN = idOf('dead')
const siblingDoc = {
  Id: SIBLING,
  Name: '/app-b-web-1',
  Mounts: [{ Type: 'volume', Name: 'app-b_data', Destination: '/data', RW: true }],
}
const siblingMounts = [{ kind: 'volume', name: 'app-b_data', target: '/data', readOnly: false }]

/** A scripted engine: `ps` answers `psSets` in order (the last repeats); `inspect` answers `docs` or throws. */
function engine(
  psSets: readonly (readonly string[])[],
  docs: ReadonlyMap<string, Record<string, unknown>>,
) {
  const calls: (readonly string[])[] = []
  let psAt = 0
  const exec: DbPlantExecutor = {
    run: async argv => {
      assertSandboxRuleArgv([...argv], 'lab')
      calls.push(argv)
      if (argv[0] === 'ps') return `${psSets[Math.min(psAt++, psSets.length - 1)].join('\n')}\n`
      assert.deepEqual(argv.slice(0, 3), ['inspect', '--type', 'container'])
      const ids = argv.slice(3)
      const missing = ids.find(id => !docs.has(id))
      if (missing !== undefined) throw new Error(`Error: No such container: ${missing}`)
      return JSON.stringify(ids.map(id => docs.get(id)))
    },
  }
  return { exec, calls }
}

const run = (exec: DbPlantExecutor) =>
  otherContainerMounts(exec, {
    runId: 'run-a',
    primary: PRIMARY,
    signal: new AbortController().signal,
  })

test('an unrelated container exiting between ps and inspect is skipped, the live sibling still attested', async () => {
  const { exec, calls } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  assert.deepEqual(await run(exec), { kind: 'attested', mounts: siblingMounts })
  assert.deepEqual(calls.at(-1), ['inspect', '--type', 'container', SIBLING])
})

test('a still-running container that cannot be inspected stays unattested (fail closed)', async () => {
  const { exec } = engine([[PRIMARY.id, BROKEN]], new Map())
  const got = await run(exec)
  assert.equal(got.kind, 'unattested')
  assert.match(
    got.kind === 'unattested' ? got.detail : '',
    new RegExp(`running container ${BROKEN}`),
  )
})

test('mid-fallback: a container gone on re-check is skipped; one still listed is unattested', async () => {
  // Listed by the fallback ps, uninspectable, then absent on the confirming ps: skipped.
  const gone = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, siblingDoc]]),
  )
  assert.deepEqual(await run(gone.exec), { kind: 'attested', mounts: siblingMounts })
  // Same, but the confirming ps still lists it: unattested.
  const stuck = engine([[PRIMARY.id, VANISHED, SIBLING]], new Map([[SIBLING, siblingDoc]]))
  assert.equal((await run(stuck.exec)).kind, 'unattested')
})

test('a failing fallback ps is unattested; an unattested sibling mount in the fallback is unattested', async () => {
  let psCalls = 0
  const psFails: DbPlantExecutor = {
    run: async argv => {
      if (argv[0] === 'ps') {
        if (psCalls++ > 0) throw new Error('engine: ps failed')
        return `${PRIMARY.id}\n${VANISHED}\n`
      }
      throw new Error(`Error: No such container: ${VANISHED}`)
    },
  }
  assert.equal((await run(psFails)).kind, 'unattested')
  const npipe = { ...siblingDoc, Mounts: [{ Type: 'npipe', Destination: '/x' }] }
  const { exec } = engine(
    [
      [PRIMARY.id, VANISHED, SIBLING],
      [PRIMARY.id, SIBLING],
    ],
    new Map([[SIBLING, npipe]]),
  )
  const got = await run(exec)
  assert.equal(got.kind, 'unattested')
  assert.match(got.kind === 'unattested' ? got.detail : '', /no attested source/)
})

test('an aborted caller still rejects from the fallback', async () => {
  const ac = new AbortController()
  const exec: DbPlantExecutor = {
    run: async argv => {
      if (argv[0] === 'ps') return `${PRIMARY.id}\n${VANISHED}\n`
      ac.abort()
      throw new Error('aborted')
    },
  }
  await assert.rejects(
    otherContainerMounts(exec, { runId: 'run-a', primary: PRIMARY, signal: ac.signal }),
  )
})
