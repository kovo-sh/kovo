/**
 * The gates a restored VM clone passes before anything may dial it, the phase order they sit in, the template identity
 * check in front of them, and the per-grade memory ledger behind them. No VM is started.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { appendFileSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  LabForkRssLedger,
  measureVmClonePrivateBytes,
} from '../src/server/runtime/lab/lab-fork-memory.ts'
import {
  CloneGateRefusal,
  HOST_REALTIME_RESOLUTION_NS,
  attestCleanS0Heap,
  attestCloneGates,
} from '../src/server/runtime/lab/vm/vm-clone-gates.ts'
import type { CloneGateCode } from '../src/server/runtime/lab/vm/vm-clone-gates.ts'
import { openCloneIngress } from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import type {
  ClonePhase,
  GatedClone,
  ServingClone,
} from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { topologyDigestOf } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import {
  checkTemplate,
  createCaptureRam,
  prepareTemplateDir,
  sealTemplate,
  templateFiles,
} from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { testS0State } from './helpers/fork-db-ports.ts'

const MIB = 1024 ** 2
const NEVER = new AbortController().signal
const TICK = HOST_REALTIME_RESOLUTION_NS
const T0 = 1_800_000_000_000n * 1_000_000n
const TEMPLATE_GEN = '11111111-2222-4333-8444-555555555555'
const CLONE_GEN = '99999999-2222-4333-8444-555555555555'
const VMSTATE = 'a'.repeat(64)

const PASSING = {
  template: { vmstateSha256: VMSTATE, templateGenId: TEMPLATE_GEN },
  restoredVmstateSha256: VMSTATE,
  cloneGenId: CLONE_GEN,
  guestGenId: CLONE_GEN.toUpperCase(),
  clock: { hostBeforeNs: T0, guestRealtimeNs: T0 + 5n, hostAfterNs: T0 + 3n * TICK },
}

function published(t: TestContext, name: string): Record<string, unknown>[] {
  const seen: Record<string, unknown>[] = []
  const listener = (message: unknown): void => void seen.push(message as Record<string, unknown>)
  subscribe(name, listener)
  t.after(() => void unsubscribe(name, listener))
  return seen
}

describe('clone gates', () => {
  const refusedAs = (code: CloneGateCode, change: Partial<typeof PASSING>): void =>
    assert.throws(
      () => attestCloneGates({ ...PASSING, ...change }),
      (err: unknown) => err instanceof CloneGateRefusal && err.code === code,
      code,
    )
  const clockAt = (guestRealtimeNs: bigint) => ({ clock: { ...PASSING.clock, guestRealtimeNs } })

  test('a clone that passes them all gets one receipt and one clean heap naming it', t => {
    const seen = published(t, 'lab.fork.vm_clone_clock_bracket_attested')
    const gates = attestCloneGates(PASSING)
    assert.equal(gates.cloneGenId, CLONE_GEN)
    assert.equal(gates.templateGenId, TEMPLATE_GEN)
    assert.equal(seen.length, 1)
    const heap = attestCleanS0Heap({ kind: 'snapshot_clone', gates })
    assert.equal(heap.heapEpoch, 0)
    assert.deepEqual(heap.origin, { kind: 'snapshot_clone', gates })
  })

  test('refuses another vmstate, an equal generation and one the guest does not see', t => {
    const seen = published(t, 'lab.fork.vm_clone_clock_bracket_attested')
    refusedAs('vmstate_mismatch', { restoredVmstateSha256: 'b'.repeat(64) })
    refusedAs('generation_not_diverged', { cloneGenId: TEMPLATE_GEN, guestGenId: TEMPLATE_GEN })
    refusedAs('generation_not_observed', { guestGenId: TEMPLATE_GEN })
    assert.equal(seen.length, 0)
  })

  test('the guest clock lies within the host readings, give or take their own resolution only', () => {
    const { hostBeforeNs, hostAfterNs } = PASSING.clock
    refusedAs('clock_outside_bracket', clockAt(hostBeforeNs - 1n))
    refusedAs('clock_outside_bracket', clockAt(hostAfterNs + TICK))
    for (const inside of [hostBeforeNs, hostAfterNs, hostAfterNs + TICK - 1n])
      assert.equal(
        attestCloneGates({ ...PASSING, ...clockAt(inside) }).clock.guestRealtimeNs,
        inside,
      )
    // A host clock set back between its two readings brackets nothing.
    refusedAs('clock_outside_bracket', {
      clock: { hostBeforeNs, guestRealtimeNs: hostBeforeNs, hostAfterNs: hostBeforeNs - 2n * TICK },
    })
  })

  test('ingress opens on a gated clone only', async () => {
    let opened = 0
    const at = (phase: ClonePhase): GatedClone =>
      ({
        ...{ phase, forkId: 'f1' },
        serve: () => {
          opened += 1
          return Promise.resolve({ phase: 'serving' } as ServingClone)
        },
      }) as unknown as GatedClone
    await assert.rejects(
      openCloneIngress(at('restored_paused'), NEVER),
      /restored_paused, not gated/,
    )
    await assert.rejects(openCloneIngress(at('serving'), NEVER), /serving, not gated/)
    assert.equal(opened, 0)
    assert.equal((await openCloneIngress(at('gated'), NEVER)).phase, 'serving')
    assert.equal(opened, 1)
  })
})

describe('template identity', () => {
  const guest = {
    ...{ shape: { cpus: 1, memoryMiB: 1 }, agentPort: 7000, appPort: 8080 },
    agentKey: Buffer.alloc(32),
  }
  const topologyDigest = topologyDigestOf(guest.shape)
  const binding = { s0Epoch: 'epoch-1', s0State: testS0State('digest-1'), topologyDigest }

  async function sealed(t: TestContext) {
    const dir = mkdtempSync('/var/tmp/kovo-vm-template-')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    await prepareTemplateDir(dir, process.env, NEVER)
    await createCaptureRam(dir, guest.shape.memoryMiB)
    const files = templateFiles(dir)
    writeFileSync(files.disk, 'disk')
    writeFileSync(files.vmstate, 'vmstate')
    const ids = { templateId: 't1', templateGenId: randomUUID() }
    return { files, template: await sealTemplate(dir, { ...ids, ...binding }, guest, NEVER) }
  }

  test('an untouched template matches; its files are 0600 and its RAM file has full size', async t => {
    const { files, template } = await sealed(t)
    const check = await checkTemplate(template, binding, NEVER)
    assert.deepEqual(check, { kind: 'match', vmstateSha256: template.identity.vmstateSha256 })
    for (const file of Object.values(files)) assert.equal(statSync(file).mode & 0o777, 0o600, file)
    assert.equal(template.ramBytes, guest.shape.memoryMiB * MIB)
  })

  test('another S_0, database, machine or byte names the field that no longer matches', async t => {
    const { template } = await sealed(t)
    const sqlDigest = sha256OfParts(['digest-1'])
    const manifestDigest = sha256OfParts(['a sibling'])
    for (const [field, other] of [
      ['s0Epoch', { s0Epoch: 'other' }],
      ['topologyDigest', { topologyDigest: 'other' }],
      ['s0StateDigest', { s0State: testS0State('other') }],
      ['s0StateDigest', { s0State: { kind: 'opaque_only', manifestDigest: sqlDigest } }],
      ['s0StateDigest', { s0State: { kind: 'sql_and_opaque', sqlDigest, manifestDigest } }],
    ] as const)
      assert.deepEqual(await checkTemplate(template, { ...binding, ...other }, NEVER), {
        ...{ kind: 'mismatch', field },
      })
    for (const [name, field] of [
      ['ram', 'templateRamSha256'],
      ['disk', 'templateDiskSha256'],
      ['vmstate', 'vmstateSha256'],
    ] as const) {
      const fresh = await sealed(t)
      appendFileSync(fresh.files[name], 'x')
      const check = await checkTemplate(fresh.template, binding, NEVER)
      assert.deepEqual(check, { kind: 'mismatch', field })
    }
  })
})

describe('memory by entropy grade', () => {
  const RUN = 'run-a'
  const load = {
    ...{ armed: true, waiting: 0, activeNonIdle: 3, arrivalsInFastestBootWindow: 0 },
    ...{ stocked: 0, launching: 0, hostAvailableBytes: 4096 * MIB, hostCpus: 8, forkCpus: 1 },
  }
  const measured = (bytes: number) => () => Promise.resolve({ kind: 'measured', bytes } as const)

  test('a grade never sizes the other, and the template is charged once', async t => {
    const seen = published(t, 'lab.fork.standby_sized.vm_private_measured')
    const ledger = new LabForkRssLedger(() => {})
    ledger.chargeTemplateRam(RUN, 't1', 1024 * MIB)
    ledger.chargeTemplateRam(RUN, 't1', 1024 * MIB)
    assert.throws(() => ledger.chargeTemplateRam(RUN, 't2', 1024 * MIB), /already charges/)
    const cloneBytes = () => ledger.forkMemoryBytes(RUN, 'template_clone', 4096 * MIB)
    assert.equal(cloneBytes(), 1024 * MIB, 'an unmeasured clone may dirty its whole RAM')
    await ledger.sample(RUN, 'independent_boot', measured(2048 * MIB))
    assert.equal(seen.length, 0)
    assert.equal(cloneBytes(), 1024 * MIB)
    await ledger.sample(RUN, 'template_clone', measured(100 * MIB))
    await ledger.sample(RUN, 'template_clone', measured(60 * MIB))
    assert.deepEqual(
      seen.map(s => s.privateBytes),
      [100 * MIB, 60 * MIB],
    )
    assert.equal(cloneBytes(), 100 * MIB)
    assert.equal(ledger.forkMemoryBytes(RUN, 'independent_boot', 4096 * MIB), 2048 * MIB)
    const cold = ledger.sizing(RUN, 'independent_boot', 4096 * MIB, load)
    const clones = ledger.sizing(RUN, 'template_clone', 4096 * MIB, load)
    assert.equal(cold.poolBytes - clones.poolBytes, 512 * MIB, 'half of the 1 GiB template')
    assert.equal(cold.depth, 1)
    assert.equal(clones.depth, 3)
    await ledger.drop(RUN)
    assert.equal(cloneBytes(), 4096 * MIB)
  })

  test('private bytes are read from the process that carries the token, or not at all', async () => {
    const vmToken = process.execPath
    const own = await measureVmClonePrivateBytes({ pid: process.pid, vmToken }, NEVER)
    assert.equal(own.kind, 'measured', JSON.stringify(own))
    const other = { pid: process.pid, vmToken: randomUUID() }
    assert.equal((await measureVmClonePrivateBytes(other, NEVER)).kind, 'unmeasured')
    const aborted = AbortSignal.abort(new Error('fork torn down'))
    const late = await measureVmClonePrivateBytes({ pid: process.pid, vmToken }, aborted)
    assert.equal(late.kind, 'unmeasured')
  })
})
