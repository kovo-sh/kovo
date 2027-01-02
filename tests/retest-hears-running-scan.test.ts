/**
 * A Verify-Fix retest that runs beside the scan of its run (<5s, `$0`, Rung 1). Real 127.0.0.1 app, broker, prove host,
 * run store and replay retest, untouched kernel. The retest records into a fact log of its own; a write the scan makes
 * to the same app inside the proof must still cost the retest its confirmation (`inconclusive`). TP twins: beside a
 * scan that only reads, and with no scan at all, it reproduces the finding. The last test joins the production live seam.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { hearScanDispatches, shareScanDispatches } from '../src/server/verify/scan-dispatch-feed.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { startJsonFixture, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { answering } from './helpers/result-arms.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** A note needs an account to be made, and its owner's to be read, except by a visitor who has none. */
function startApp(t: TestContext): Promise<string> {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  return startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (method === 'POST') {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const id = `note_${randomBytes(12).toString('hex')}`
      const note = { id, owner: actor, body: String(json['body']) }
      notes.set(id, note)
      return [201, note]
    }
    const note = notes.get(url.pathname.split('/')[3] ?? '')
    if (note === undefined) return [404, { error: 'not_found' }]
    return actor === null || note.owner === actor ? [200, note] : [403, { error: 'forbidden' }]
  })
}

const PROOF = {
  ...{ oracle: 'tenancy_canary', mode: 'read' },
  script: `
  const canary = kovo.mint('victimCanary')
  const made = await kovo.setup(() =>
    kovo.user('bob').fetch('/api/notes', { method: 'POST', json: { body: canary } }))
  const path = '/api/notes/' + (await made.json()).id
  await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json: { body: 'draft' } })
  await kovo.user('alice').fetch(path)
  await kovo.probe(() => kovo.user('anonymous').fetch(path))
`,
} as const

function grantOf(origin: string): Grant {
  const persona = ({ handle, tenant, role, token }: LoopbackPersona) =>
    ({
      ...{ id: `persona-${handle}`, handle, roleLabel: role, tenantRef: tenant },
      ...{ originAllowlist: [origin], authKind: 'header', headerName: 'X-Fixture-Session' },
      ...{ secret: token, canaryMarkers: [] },
      session: { headerType: 'header', value: token, adapterUsed: 'static' },
    }) as ResolvedPersona
  return {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => new URL(o).origin === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    personas: new Map(PERSONAS.map(p => [p.handle, persona(p)])),
    secrets: PERSONAS.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` })),
  }
}

async function approvedStore(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'retest-beside-scan-'))
  const storage = openPrimedStore(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId, projectId } = await setupApprovedRun(storage, {
    seeds: [origin],
    environment: 'local-lab',
  })
  return { storage, runId, reposDir: projectReposDir(storage.directory, projectId) }
}

/** Retests the finding; the scan of its run sends one `scanSends` request as each write of the retest is answered. */
async function retestBeside(t: TestContext, scanSends: 'POST' | 'GET' | null) {
  const origin = await startApp(t)
  const grant = grantOf(origin)
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const { storage, runId, reposDir } = await approvedStore(t, origin)
  const findingId = 'finding-beside-scan'
  const artifact = buildPersistedProveArtifact({
    ...{ proof: PROOF, targetOrigin: origin, createdAt: 0 },
    personas: provePersonasOfGrant(grant),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const scan = new HostFactLog()
  if (scanSends !== null) t.after(shareScanDispatches(runId, scan))
  let sent = 0
  const result = await retestPersistedProveArtifact({
    spec: { kind: 'http_chain', origin, steps: [] },
    ...{ broker, grant, signal: AbortSignal.timeout(10_000) },
    ...{ storage, runId, assignmentId: 'a1', findingId, reposDir },
    onExchange: ex => {
      if (ex.method !== 'POST' || scanSends === null) return undefined
      const hop = originDispatchLedgerOf(scan).dispatch(origin, scanSends, { kind: 'canonical' })
      hop.admitted()
      const fact = { exchangeId: `scan-${++sent}`, origin, method: scanSends, status: 200 }
      hop.recorded(scan.recordExchange({ ...fact, pathAndQuery: '/api/notes/other' }))
      hop.settle()
      return undefined
    },
  })
  assert.ok(result)
  return { verdict: result.verdict, observed: result.replay.outcome.observed, sent }
}

test('a write of the running scan inside the proof makes the retest inconclusive', async t => {
  const { verdict, observed, sent } = await retestBeside(t, 'POST')
  assert.ok(sent > 0, 'the scan wrote during the retest')
  assert.equal(verdict, 'inconclusive', observed)
  assert.match(observed, /retest_rejected_flash_suppliable/, 'the kernel refused the window')
})

test('TP twin: beside a scan that only reads, the retest reproduces the finding', async t => {
  const { verdict, observed, sent } = await retestBeside(t, 'GET')
  assert.ok(sent > 0, 'the scan read during the retest')
  assert.equal(verdict, 'reproduced', observed)
})

test('TP twin: with no scan running, the retest reproduces the finding', async t => {
  const { verdict, observed } = await retestBeside(t, null)
  assert.equal(verdict, 'reproduced', observed)
})

test('the live seam of a run shares its requests with a retest until the run ends', async t => {
  const origin = await startApp(t)
  const { storage, runId } = await approvedStore(t, origin)
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const graph = composeRun(
    {
      ...{ storage, broker, personaAuth: new PersonaAuthManager(), profiles: [] },
      canaryBroker: new CanaryBroker({ storage }),
      ...{ signal: new AbortController().signal, maxDurationMs: 60_000, permitted: () => true },
    },
    storage.run(runId),
  )
  const retest = new HostFactLog()
  t.after(hearScanDispatches(runId, retest))
  const heard = () =>
    originDispatchLedgerOf(retest)
      .unrecorded()
      .map(({ origin: at, method, settledAfterSeq }) => ({ at, method, settledAfterSeq }))
  const scans: HostFactLog[] = []
  await runRunSession(
    graph,
    storage.run(runId),
    {
      kind: 'null',
      worker: { title: 'scan', objective: 'send one request beside a retest' },
      prepare: (_graph, run) => run,
      drive: async session => {
        const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
        assert.ok(seam.v9Transport && seam.swarmRuntime?.factLog)
        scans.push(seam.swarmRuntime.factLog)
        const { status } = await answering(seam.v9Transport)({
          ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
          ...{ origin, method: 'GET', path: '/api/notes/none', headers: {} },
        })
        assert.equal(status, 404)
        seam.onComplete?.({
          ...{ turnsExecuted: 0, assets: [], confirmedFindings: [], stopReason: 'finished' },
        } as never)
      },
    },
    sourceDirOf(storage, runId),
  )
  assert.deepEqual(heard(), [{ at: origin, method: 'GET', settledAfterSeq: 0 }])
  await disposeRunScope(runId)
  // The scan has ended: a retest that begins now is joined to no list.
  const later = new HostFactLog()
  t.after(hearScanDispatches(runId, later))
  const [scan] = scans
  assert.ok(scan)
  const late = originDispatchLedgerOf(scan).dispatch(origin, 'POST', { kind: 'canonical' })
  late.admitted()
  late.settle()
  assert.deepEqual(originDispatchLedgerOf(later).unrecorded(), [])
})
