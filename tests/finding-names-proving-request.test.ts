/**
 * A persisted finding names the request that proved it, never another one of its round. Real chain: a loopback target ->
 * the request broker -> the real prove host -> the untouched kernel -> `bindHostReceiptPersistence` -> a recording sink.
 *
 *  - a create without a login, proved by the host's DB bracket, names the anonymous write, not the last readback;
 *  - a write the target refused and still stored names that write, not the allowed probe beside it;
 *  - each clean twin confirms and persists nothing.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostReceiptTarget,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { confirmingRound } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { mediaUploadProveHost, type MediaUploadVariant } from './helpers/media-upload-prove-host.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// @ts-expect-error the last request on record is no address: `tsc` refuses the guess
void ({ kind: 'last_cited' } satisfies HostReceiptTarget)

/** A sink that only remembers what it was asked to confirm. */
function recordingSink() {
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  return { sink, addresses: () => confirms.map(c => `${c.method} ${c.path}`) }
}

describe('a create without a login, proved by the DB row-insert bracket', () => {
  const SCRIPT = `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
await kovo.control(() => upload('owner'))
await kovo.users.anon.fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => upload('anonymous'))
`
  const prove = async (t: TestContext, variant: MediaUploadVariant) => {
    const { host, factLog } = await mediaUploadProveHost(t, variant)
    const { outcome, probeExchangeId } = await host.runProofScriptDecisive({
      oracle: 'missing_authentication',
      script: SCRIPT,
    })
    const { sink, addresses } = recordingSink()
    const round = confirmingRound(outcome)
    const ref = bindHostReceiptPersistence({ sink, factLog, secrets: [] })({
      ...{ oracle: 'missing_authentication', vulnClass: 'missing_authentication' },
      ...{ confirmed: outcome.confirmed, reasonCode: outcome.reasonCode ?? '' },
      ...{ exchangeIds: (round?.['exchangeIds'] ?? []) as string[], oobEventIds: [] },
      target: hostReceiptTargetOf(round, probeExchangeId),
      settlement: 'two_round',
    })
    return { outcome, round, ref, addresses: addresses() }
  }

  test('TP twin: the finding names the anonymous upload, never the outsider readback after it', async t => {
    const { outcome, round, ref, addresses } = await prove(t, 'vulnerable')
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
    assert.equal(round?.['plane'], 'db_row_insert')
    assert.ok(ref)
    assert.deepEqual(addresses, ['POST /api/w/w1/media/upload'])
    assert.equal(outcome.probeMethod, 'POST')
  })

  test('clean twin: a guarded upload confirms and persists nothing', async t => {
    const { outcome, ref } = await prove(t, 'guarded_upload')
    assert.equal(outcome.confirmed, false)
    assert.equal(ref, null)
  })
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'olga', tenant: 'org-a', role: 'admin', token: 'sess-olga-41d7c09be2' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'sess-mia-9b20f4e6a8' },
]
const PROJECT = '/api/projects/p1'
const SETTINGS = '/api/projects/p1/settings'

/** A member may read the project but not change its settings. The flaw: the refused settings write is stored anyway. */
function projectApp(twin: 'vulnerable' | 'clean') {
  let title = 'draft'
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === PROJECT) return [200, { id: 'p1', name: 'draft' }]
    if (url.pathname !== SETTINGS) return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, { id: 'p1', title }]
    if (actor === 'olga' || twin === 'vulnerable') title = String(json['title'] ?? '')
    return actor === 'olga' ? [200, { id: 'p1', title }] : [403, { error: 'forbidden' }]
  }
}

describe('a refused write that landed, beside an allowed probe on another route', () => {
  const SCRIPT = `
const title = kovo.mint('mutationCanary')
const change = () => kovo.user('mia').fetch('${SETTINGS}', { method: 'POST', json: { title } })
await kovo.probe(() => kovo.user('mia').fetch('${PROJECT}'))
await change()
await change()
await kovo.control('afterRead', () => kovo.user('olga').fetch('${SETTINGS}'))
`
  const prove = async (t: TestContext, twin: 'vulnerable' | 'clean') => {
    const origin = await startJsonFixture(t, PERSONAS, projectApp(twin))
    const factLog = createHostFactLog()
    const { sink, addresses } = recordingSink()
    const kernel = createSeamKernelPort(
      {
        runId: 'run-1',
        seam: {
          ...NO_SEAM_RUN_CONTROLS,
          frontierStore: NO_FRONTIER_STORE,
          getMetrics: ZERO_SEAM_METRICS,
          hostRuntime: liveHostRuntime,
          browser: null,
          v9CrossOriginRead: null,
          v9CrossSiteOrigin: null,
          hostPassiveIntrospect: { kind: 'unavailable' },
          v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
          v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
          v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
          v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
          v9LabCopy: { state: () => ({ kind: 'idle' }) },
          v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
          v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
          onEvent: () => {},
          storage: {
            event: () => {},
            recordProofAttempt: () => {},
            run: id => ({ id, approvedPersonaIds: [] }),
          },
          swarmRuntime: {
            persistSwarmLead: () => {},
            factLog,
            persistProveArtifact: () => {},
            persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
          },
        },
        counters: new Map(),
        bump: () => {},
      },
      loopbackBrokerSend(t, origin, PERSONAS, factLog),
      [origin],
      loopbackPersonaInfos(PERSONAS),
    )
    const out = await kernel.runProofScript({ oracle: 'intra_tenant_rbac', script: SCRIPT })
    return { out, addresses: addresses() }
  }

  test('TP twin: the finding names the refused write', async t => {
    const { out, addresses } = await prove(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(addresses, [`POST ${SETTINGS}`])
    assert.equal(out.probeMethod, 'POST')
  })

  test('clean twin: a refused write that stored nothing persists nothing', async t => {
    const { out, addresses } = await prove(t, 'clean')
    assert.equal(out.confirmed, false)
    assert.deepEqual(addresses, [])
  })
})
