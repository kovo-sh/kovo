/**
 * Re-verifying a lead (stored or finding-backed) always targets the lead's own host. Once that host leaves the approved scope the request is
 * refused before any command or disposition write, instead of running on the first approved host.
 * The real store, scope command and RPC handler run over a temp folder: no network, no Docker.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import { Execution } from '../src/server/execution.ts'
import { runsRepo } from '../src/server/storage/repos/runs.ts'
import { NoStep } from '../src/server/storage/step-machine.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun, withEnv } from './v4-tier-helpers.ts'
import { holdEnv } from './helpers/env-hold.ts'

const FIRST = 'http://127.0.0.1:4310'
const SECOND = 'http://127.0.0.1:4311'

/** A run with two approved hosts and one open lead on `leadOrigin`; `commands` and `wakes` record what the RPC sent. */
async function harness(t: TestContext, leadOrigin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-reverify-scope-'))
  const store = openPrimedStore(dir)
  const wakes: true[] = []
  class WatchedExecution extends Execution {
    override wake(): void {
      wakes.push(true)
      super.wake()
    }
  }
  // The scan it wakes finds no container program on this computer.
  const docker = holdEnv({ DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock' })
  const execution = new WatchedExecution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    docker[Symbol.dispose]()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(store, { seeds: [FIRST, SECOND] })
  const lead = store.upsertVerificationLead({
    ...{ runId: run.id, origin: leadOrigin, operationKey: 'GET /api/notes/:id' },
    ...{ vulnClass: 'explore_unproved', oracle: 'explore_unproved', method: 'GET' },
    ...{ pathTemplate: '/api/notes/:id', rejectCode: null, admitClass: 'explore_unproved' },
    ...{ witnessKind: 'explore_served_2xx', exchangeIds: ['bx-1'], kisSnapshotId: null },
    missingFact: null,
  })
  const repo = runsRepo(store)
  const commands: Parameters<typeof repo.command>[0][] = []
  const context = createActionContext({
    store: () => store,
    runs: () => ({
      ...repo,
      command: input => {
        commands.push(input)
        return repo.command(input)
      },
    }),
    execution: () => execution,
  })
  const assetOn = (origin: string): string => {
    const asset = run.candidates.find(c => c.origin === origin)
    assert.ok(asset, `${origin} is a candidate`)
    return asset.id
  }
  const reverify = () =>
    leadsRpc.reverifyLead(context, { runId: run.id, leadId: lead.id, title: 'ignored' })
  /** A finding-backed lead has no stored row: the browser sends its title and, when known, its origin. */
  const reverifyFindingBacked = (origin?: string) =>
    leadsRpc.reverifyLead(context, {
      ...{ runId: run.id, title: 'Draft finding' },
      ...(origin ? { origin } : {}),
    })
  const disposition = () =>
    store.listVerificationLeadsForRun(run.id).find(l => l.id === lead.id)?.operatorDisposition
  return { store, run, commands, wakes, assetOn, reverify, reverifyFindingBacked, disposition }
}

type Harness = Awaited<ReturnType<typeof harness>>

function assertRefusedUntouched(h: Harness, host: string, reverify: () => unknown = h.reverify) {
  const steps = h.store.listChainSteps(h.run.id).length
  assert.throws(reverify, (error: Error) => {
    assert.match(error.message, /no longer in the approved scope/)
    assert.ok(error.message.includes(host), 'the error names the lead host')
    return true
  })
  assert.deepEqual(h.commands, [], 'no command was dispatched')
  assert.deepEqual(h.wakes, [], 'execution was not woken')
  assert.equal(h.store.listChainSteps(h.run.id).length, steps, 'no step on another host')
  assert.equal(h.disposition(), 'open')
}

test('a lead whose host was removed from the approved scope is refused before any write', async t => {
  const h = await harness(t, SECOND)
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    h.store.command({
      requestId: randomUUID(),
      runId: h.run.id,
      action: 'scope',
      expectedScopeRevision: h.run.scopeRevision,
      assetIds: [h.assetOn(FIRST)],
      consent: true,
      approvedPersonaIds: [],
    }),
  )
  const { approved, candidates } = h.store.run(h.run.id)
  assert.deepEqual(approved, [h.assetOn(FIRST)])
  assert.ok(
    candidates.some(c => c.origin === SECOND),
    'still a candidate, only not approved',
  )
  assertRefusedUntouched(h, '127.0.0.1:4311')
})

test('a lead whose host is not a candidate at all is refused before any write', async t => {
  assertRefusedUntouched(await harness(t, 'http://127.0.0.1:4999'), '127.0.0.1:4999')
})

test('a lead on an approved host targets that host, not the first approved one', async t => {
  const h = await harness(t, SECOND)
  assert.equal(h.run.candidates.find(c => h.run.approved.includes(c.id))?.origin, FIRST)
  h.reverify()
  assert.equal(h.commands.length, 1)
  const [command] = h.commands
  assert.ok(command?.action === 'inject_hint')
  assert.equal(command.targetAssetId, h.assetOn(SECOND))
  const step = h.store.listChainSteps(h.run.id).find(s => s.title.startsWith('Operator hint'))
  assert.deepEqual(step?.targetAssetIds, [h.assetOn(SECOND)])
  assert.equal(h.wakes.length, 1)
  assert.equal(h.disposition(), 'reverify_requested')
})

const hintSteps = (h: Harness) =>
  h.store.listChainSteps(h.run.id).filter(s => s.title.startsWith('Operator hint'))

test('a finding-backed lead on a host outside the approved scope is refused before any write', async t => {
  const h = await harness(t, SECOND)
  const away = 'http://127.0.0.1:4999'
  assertRefusedUntouched(h, '127.0.0.1:4999', () => h.reverifyFindingBacked(away))
})

test('a finding-backed lead targets its own approved host, or none when its host is unknown', async t => {
  const h = await harness(t, SECOND)
  h.reverifyFindingBacked(SECOND)
  h.reverifyFindingBacked()
  assert.deepEqual(
    hintSteps(h).map(s => [s.targetAssetIds, s.sourceOrigins]),
    [
      [[h.assetOn(SECOND)], [SECOND]],
      [[], []],
    ],
  )
})

test('a follow-up sent for a host that is not approved is refused, and nothing is stored', async t => {
  const h = await harness(t, SECOND)
  const send = () =>
    h.store.command({
      ...{ requestId: randomUUID(), runId: h.run.id, action: 'inject_hint' },
      ...{ hint: 'Look again', targetAssetId: randomUUID() },
    })
  assert.throws(send, { message: NoStep.OutOfScope })
  assert.deepEqual(hintSteps(h), [])
})
