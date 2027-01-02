/**
 * A lab that Kovo refuses to start gets the stop signal in all its containers at once. Every other stop that keeps a lab ends a service
 * before those it depends on. The Docker here is a stand-in with three services, and what a build that ended halfway left running.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { heldRestarts, heldSwaps } from '../packages/cli/src/lab-folders.mjs'
import {
  KOVO_STARTS_IT,
  restLab,
  stopAndKeepLabs,
  stopLab,
  stopRefusedLab,
} from '../packages/cli/src/lab-stop.mjs'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const LAB = 'kovo-lab-shop-1a2b'
const SERVICES = ['web', 'api', 'db']
const IN_ORDER = `compose -p ${LAB} stop`
const ALL = 'stop web api db gate'
const MEMORY = 256
const SWAP = 300
const clock = { now: () => 0, sleep: async () => {} }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** `stops`: whether Docker can stop the containers. */
function runningLab(t, { stops = true } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-refused-stop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const containers = SERVICES.map(id => ({
    ...{ id, policy: { Name: 'always', MaximumRetryCount: 0 }, mode: 'default' },
    state: { Status: 'running', ExitCode: 0, Error: '', StartedAt: '2026-01-01T00:00:00Z' },
    ...{ memory: MEMORY, swap: SWAP, networks: { default: { NetworkID: 'n1' } } },
  }))
  let gateRuns = true
  /** Every command that changes a container. */
  const did = []
  const docker = async args => {
    const asked = containers.filter(({ id }) => args.includes(id))
    const cmd = args.join(' ')
    if (args[0] === 'ps') {
      if (cmd.includes('lab-build')) return ok(gateRuns ? 'gate\n' : '')
      if (!cmd.includes(`com.docker.compose.project`)) return ok()
      if (args.includes('--format')) return ok(`${LAB}\n`)
      const listed = containers.filter(
        ({ state }) => args[1].includes('a') || state.Status === 'running',
      )
      return ok(listed.map(({ id }) => `${id}\n`).join(''))
    }
    if (args[0] === 'container') return ok(asked.map(one => `${JSON.stringify(one)}\n`).join(''))
    if (args[0] === 'volume') return ok()
    did.push(cmd)
    if (args[0] === 'stop') {
      if (!stops) return { code: 1, stdout: '', stderr: 'cannot stop container db' }
      for (const { state } of asked) state.Status = 'exited'
      if (args.includes('gate')) gateRuns = false
    } else if (args[0] === 'update') {
      for (const one of asked)
        if (args[1] === '--restart') one.policy = { Name: args[2], MaximumRetryCount: 0 }
        else one.swap = Number(args[2])
    } else if (cmd.startsWith(`network connect ${KOVO_STARTS_IT}`)) {
      for (const { networks } of asked) networks[KOVO_STARTS_IT] = { NetworkID: '' }
    } else assert.fail(cmd)
    return ok()
  }
  const compose = async args => {
    did.push(`compose ${args.join(' ')}`)
    return ok()
  }
  const engine = { docker, compose, sandbox: idleSandbox(home) }
  return {
    home,
    engine,
    containers,
    did,
    stopsMade: () => did.filter(cmd => /^(stop|compose) /.test(cmd)),
  }
}

test('a refused lab gets one stop for all its containers, and none in order', async t => {
  const { home, engine, did } = runningLab(t)
  const said = await stopRefusedLab(clock, engine, home, LAB)
  assert.equal(said, ' Kovo stopped the lab, which was still running; its data stays.')
  assert.deepEqual(did, [
    'update --restart no web api db',
    ALL,
    ...SERVICES.map(id => `network connect ${KOVO_STARTS_IT} ${id}`),
    'update --memory-swap 1 web api db',
  ])
  const each = value => Object.fromEntries(SERVICES.map(id => [id, value]))
  assert.deepEqual(
    [heldRestarts(home, LAB), heldSwaps(home, LAB)],
    [each('always'), each(SWAP)],
    'the next start puts them back',
  )
})

test('a refused lab that Docker cannot stop: the answer says why, and no other stop is tried', async t => {
  const { home, engine, stopsMade } = runningLab(t, { stops: false })
  assert.match(
    await stopRefusedLab(clock, engine, home, LAB),
    /could not stop the lab that an earlier start left \(cannot stop container db\)/,
  )
  assert.deepEqual(stopsMade(), [ALL])
})

test('a refused lab rests like any other: no restart policy, both locks, the same containers', async t => {
  const [refused, rested] = [runningLab(t), runningLab(t)]
  await stopRefusedLab(clock, refused.engine, refused.home, LAB)
  await restLab(clock, rested.engine, rested.home, LAB, 'ours')
  for (const { state, policy, swap, networks } of refused.containers) {
    assert.deepEqual([state.Status, policy.Name, swap], ['exited', 'no', 1])
    // The network that no Docker has, beside the lab's own.
    assert.deepEqual(networks, {
      default: { NetworkID: 'n1' },
      [KOVO_STARTS_IT]: { NetworkID: '' },
    })
  }
  assert.deepEqual(refused.containers, rested.containers)
  // Nothing that removes a container or a volume was run: the stand-in knows no such command.
  assert.deepEqual(
    refused.did,
    rested.did.filter(cmd => cmd !== IN_ORDER),
  )
})

const inOrder = {
  'kovo lab stop, or setup moving on': (engine, home) =>
    restLab(clock, engine, home, LAB, { stopped: 'by the test' }),
  'a path that leads elsewhere': (engine, home) => restLab(clock, engine, home, LAB, 'ours'),
  'kovo down': (engine, home) => stopLab(clock, engine, home, LAB),
  'an uninstall that keeps the lab': async (engine, home) => {
    const kept = await stopAndKeepLabs(clock, engine, home, project => project === LAB)
    assert.equal(kept.kind, 'done', JSON.stringify(kept))
    return kept.labs[0].stop
  },
}
for (const [how, stop] of Object.entries(inOrder))
  test(`${how}: a service stops before those it depends on, then the rest`, async t => {
    const { home, engine, stopsMade } = runningLab(t)
    assert.deepEqual(await stop(engine, home), { kind: 'stopped' })
    assert.deepEqual(stopsMade(), [IN_ORDER, ALL])
  })
