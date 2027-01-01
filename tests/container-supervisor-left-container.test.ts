/**
 * Recovery of a run whose `--rm` helper has just exited: Docker is already removing it, which on a loaded engine takes
 * seconds, and refuses a second `rm` meanwhile. Such a container is not left over; one Docker still holds in the end is.
 * The engine here answers as Docker 29.10 did when `lab-fork-opaque-quiesce.test.ts` failed on it (SIGKILL case).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_CONTAINER_RM_TIMEOUT_MS } from '../src/server/run-safety-budgets.ts'
import {
  ContainerSupervisor,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

const RUN = 'run-left-a'
const ID = '7f37324af8d7'
const IN_PROGRESS = `Error response from daemon: removal of container ${ID} is already in progress`
const HARD = `Error response from daemon: cannot remove container "${ID}": unable to remove filesystem`

const REFUSAL_MS = LAB_CONTAINER_RM_TIMEOUT_MS / 6

/** How Docker's own removal of the exited helper goes, counted in the `rm`s it refuses meanwhile. */
type AutoRemoval =
  | { readonly kind: 'done_after'; readonly refusals: number }
  | { readonly kind: 'failed_after'; readonly refusals: number }
  | { readonly kind: 'never_ends' }

function harness(t: TestContext, removal: AutoRemoval) {
  // The engine moves the clock: every refused `rm` finds the removal `REFUSAL_MS` further on.
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const warn = t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-left-container-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  let rms = 0
  const removing = () => removal.kind === 'never_ends' || rms <= removal.refusals
  const docker = async (args: string[]): Promise<string> => {
    const held = removal.kind !== 'done_after' || removing()
    if (args[0] === 'ps') return args.includes(`label=dev.kovo.run=${RUN}`) && held ? `${ID}\n` : ''
    if (args.at(-1) !== ID) return ''
    if (args[0] === 'inspect') {
      if (held) return `${ID}\n`
      throw new Error(`error: no such object: ${ID}`)
    }
    if (args[1] !== 'rm') return `${ID}\n` // stopping an exited container succeeds
    rms++
    if (removing()) {
      t.mock.timers.tick(REFUSAL_MS)
      throw new Error(IN_PROGRESS)
    }
    if (removal.kind === 'failed_after') throw new Error(HARD)
    return '' // `rm --force` of a container that is gone exits 0
  }
  const owner = (ownerPid: number) =>
    new ContainerSupervisor({ docker, stateDir, env: {}, ownerPid, isPidAlive: () => false })
  owner(4_001).claimArtifact(RUN, { kind: 'volume', name: 'app-a-data', scope: 'fork' })
  return {
    /** `recoverAll()` of the next process. */
    recover: () => owner(4_002).recoverAll(),
    rms: () => rms,
    warned: () => warn.mock.calls.map(call => String(call.arguments[0])).join('\n'),
    record: () => readLabRunRecord(stateDir, RUN),
  }
}

describe('a container Docker is already removing', () => {
  test('is not left over when its removal ends seconds later', async t => {
    const h = harness(t, { kind: 'done_after', refusals: 4 })
    const [result] = await h.recover()
    assert.equal(result?.residual, null)
    assert.equal(h.record(), null)
    assert.equal(h.rms(), 5)
    assert.doesNotMatch(h.warned(), /retained for orphan reaping/)
  })

  test('stays left over when that removal failed, with the reason', async t => {
    const h = harness(t, { kind: 'failed_after', refusals: 4 })
    const [result] = await h.recover()
    assert.equal(result?.residual?.containers, 1)
    assert.deepEqual(h.record()?.containerNames, [ID])
    assert.equal(h.rms(), 5, 'a hard failure is not asked again')
    assert.ok(h.warned().includes(HARD), h.warned())
  })

  test('stays left over when the removal outlives the bound of one removal', async t => {
    const h = harness(t, { kind: 'never_ends' })
    const startedAt = Date.now()
    const [result] = await h.recover()
    assert.equal(result?.residual?.containers, 1)
    assert.deepEqual(h.record()?.containerNames, [ID])
    assert.ok(Date.now() - startedAt >= LAB_CONTAINER_RM_TIMEOUT_MS)
    assert.ok(h.warned().includes(IN_PROGRESS), h.warned())
  })
})
