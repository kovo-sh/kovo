/**
 * `summary.json` `agentWireExchanges` counts what the agents' own rounds sent, whichever round kind sent it: a clean twin
 * probed only by proof rounds is no vacuous deadline hold. Real wire: 127.0.0.1 fixture <- real broker <- real
 * `CodingProveHost`, whose own counters are the engine terminal event's `engineCounters`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { cliAgentWireExchanges } from '../scripts/lib/cli-scan-termination.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-5c1e93b07a' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-e2f0a6d418' },
]

/** A run whose only event is the engine's terminal event with `detail`. */
const terminalRun = (detail: Record<string, unknown>) => ({
  eventsAfter: (runId: string, id: number) =>
    id > 0
      ? []
      : [{ id: 1, runId, kind: 'v9.option7.completed', message: '', detail, createdAt: 1 }],
})

/** A clean twin (only the owner reads the note), the requests it served, and the count a scan would report. */
async function cleanTwin(t: TestContext) {
  const served = { requests: 0 }
  let note: unknown = 'note'
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, json }) => {
    served.requests += 1
    if (actor !== 'alice') return [403, { error: 'forbidden' }]
    if (method === 'POST') note = json.body
    return [200, { id: 'n1', body: note }]
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const reported = () =>
    cliAgentWireExchanges(terminalRun({ engineCounters: Object.fromEntries(counters) }), 'r')
  return { host, counters, served, reported }
}

test('a prove-only scan of a clean twin reports the exchanges its proof rounds sent', async t => {
  const { host, counters, served, reported } = await cleanTwin(t)
  const out = await host.runProofScript({
    oracle: 'cross_tenant_read',
    hypothesis: "the outsider reads the owner's note",
    script: `await kovo.prove({
      setup: () => kovo.users.owner.fetch('/api/notes', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ body: kovo.mint('victimCanary') }),
      }),
      control: () => kovo.users.owner.fetch('/api/notes/n1'),
      probe: () => kovo.users.outsider.fetch('/api/notes/n1'),
    })`,
  })
  assert.equal(out.confirmed, false, 'the clean twin still rejects')
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  assert.ok(served.requests > 0, JSON.stringify(out))
  assert.equal(counters.get('coding_prove.round_har.entries_written'), undefined, 'no explore HAR')
  assert.equal(reported(), served.requests)
})

test('an explore round counts even when its HAR could not be written', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-agent-wire-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  // `rounds` is a file, so the round's artifact directory cannot be created.
  writeFileSync(join(dir, 'rounds'), '')
  const { host, counters, served, reported } = await cleanTwin(t)
  const out = await host.runExploreScript({
    script: `await kovo.users.outsider.fetch('/api/notes/n1')`,
    archive: {
      scratchDir: dir,
      shared: { dir: join(dir, 'shared'), containerDir: '/kovo-shared' },
      runTag: 'r1',
    },
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.equal(counters.get('coding_prove.round_har.write_failed'), 1)
  assert.equal(served.requests, 1)
  assert.equal(reported(), 1)
})

test('a round that sent nothing, and host recon traffic, stay a measured 0', async t => {
  const { host, counters, served, reported } = await cleanTwin(t)
  assert.equal((await host.runExploreScript({ script: 'return 1' })).ok, true)
  const out = await host.runProofScript({
    oracle: 'cross_tenant_read',
    hypothesis: 'nothing is sent',
    script: `if (false) await kovo.prove({ probe: () => kovo.users.outsider.fetch('/api/notes/n1') })`,
  })
  assert.notEqual(out.preflightRefused, true, JSON.stringify(out))
  counters.set('broker.exchanges', 37)
  assert.equal(served.requests, 0)
  assert.equal(reported(), 0)
})

test('an engine that reported no counters is unknown, never 0', () => {
  assert.equal(cliAgentWireExchanges(terminalRun({}), 'r'), null)
  assert.equal(cliAgentWireExchanges({ eventsAfter: () => [] }, 'r'), null)
})
