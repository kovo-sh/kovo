/**
 * Composite retest post-chain readback must fail closed on a broker-cut body: the broker reports the cut on
 * `bodyTruncated`, and a prefix signed into the retest transcript as a complete body would let the kernel judge
 * terminal state from partial wire facts (hop replay already fails closed the same way).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { retestCompositeChainPatch } from '../src/server/remediation/patch-workflow.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const READBACK_PATH = '/api/v1/exports/exp-900/status'
type T = { after: (fn: () => void) => void }

function makeGrant(): Grant {
  const persona = (handle: string) => ({
    id: `p-${handle}`,
    handle,
    roleLabel: `member (${handle})`,
    originAllowlist: [ORIGIN],
    authKind: 'bearer' as const,
    headerName: 'Authorization',
    secret: `Bearer tok-${handle}`,
    canaryMarkers: [],
  })
  return {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === ORIGIN,
    audit: () => {},
    personas: new Map([
      ['alice', persona('alice')],
      ['bob', persona('bob')],
    ]),
  }
}

function makeStoreWithWorker(t: T) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-rb-trunc-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const storage = new Store(dataDir)
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'readback truncation',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const run = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'composite readback truncation',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
  const asset = storage.run(run.id).candidates[0]!
  storage.command({
    requestId: randomUUID(),
    runId: run.id,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const hydrated = storage.run(run.id)
  const worker = storage.makeWorker(hydrated, 'investigation', asset, 'Probe', 'rb worker')
  return { storage, run: hydrated, worker }
}

function replaySpec(): DeclarativeReplaySpec {
  const req = (pathAndQuery: string, persona: string) => ({
    origin: ORIGIN,
    method: 'GET' as const,
    pathAndQuery,
    persona,
    followRedirects: false,
  })
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Multi-hop cross-tenant export disclosure',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Chained directory + token mint + cross-tenant download.',
    impact: 'Foreign tenant export disclosed.',
    remediation: 'Verify tenant ownership.',
    recheckInstructions: 'Replay composite DAG.',
    assertionsJq: '.steps | length > 0',
    spaCatchallControl: false,
    steps: [
      {
        id: 'c1',
        role: 'control',
        description: 'owner read',
        request: req('/api/v1/org/directory', 'alice'),
      },
      {
        id: 'p1',
        role: 'probe',
        description: 'foreign read',
        request: req('/api/v1/exports/exp-900/download', 'bob'),
      },
    ],
  }
}

const READBACK_BODY = JSON.stringify({
  exportId: 'exp-900',
  tenantId: 'org-a',
  state: 'exported',
  rows: 120,
})

function seed(t: T) {
  const { storage, run, worker } = makeStoreWithWorker(t)
  const base = {
    runId: run.id,
    assignmentId: worker.id,
    scopeRevision: run.scopeRevision,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [] as string[],
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    durationMs: 4,
    personaHandle: 'bob',
  }
  const rec = (
    method: string,
    pathAndQuery: string,
    status: number,
    body: unknown,
    persona = 'bob',
  ) =>
    storage.recordExchange({
      ...base,
      method,
      pathAndQuery,
      status,
      body: JSON.stringify(body),
      personaHandle: persona,
    })
  const exCtrl = rec('GET', '/api/v1/exports/exp-900/download', 403, { error: 'forbidden' })
  const ex1 = rec('GET', '/api/v1/org/directory', 200, {
    tenant: 'org-b',
    directoryToken: 'dir-tok-123',
  })
  const ex2 = rec('POST', '/api/v1/exports/mint', 200, { exportToken: 'exp-tok-900' })
  const ex3 = rec('GET', '/api/v1/exports/exp-900/download', 200, {
    tenantId: 'org-a',
    invoiceId: 'inv-100',
  })
  const exRb = storage.recordExchange({
    ...base,
    method: 'GET',
    pathAndQuery: READBACK_PATH,
    status: 200,
    body: READBACK_BODY,
  })
  const cap1 = 'cap:hop-1:directory_token'
  const cap2 = 'cap:hop-2:export_token'
  const hop = (
    hopId: string,
    method: string,
    pathAndQuery: string,
    exId: string,
    produced: string[],
    consumed: string[],
  ) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery },
    exchangeIds: [exId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `${hopId} step`,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const receipt: CompositeProofReceipt = {
    chainId: `chain-rb-${randomUUID().slice(0, 8)}`,
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      hop('hop-1', 'GET', '/api/v1/org/directory', ex1.id, [cap1], []),
      hop('hop-2', 'POST', '/api/v1/exports/mint', ex2.id, [cap2], [cap1]),
      hop('hop-3', 'GET', '/api/v1/exports/exp-900/download', ex3.id, [], [cap2]),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop-1',
        toHopId: 'hop-2',
        capabilityHandle: cap1,
        sourceExchangeId: ex1.id,
        targetExchangeId: ex2.id,
      },
      {
        kind: 'value_binding',
        fromHopId: 'hop-2',
        toHopId: 'hop-3',
        capabilityHandle: cap2,
        sourceExchangeId: ex2.id,
        targetExchangeId: ex3.id,
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop-3',
      summary: 'Foreign org-a export disclosed to org-b member',
      claimedImpact: 'Foreign org-a export disclosed to org-b member',
      preChainControlExchangeIds: [exCtrl.id],
      postChainReadbackExchangeIds: [exRb.id],
    },
    replayMode: 'fresh_clean_replay',
  }
  const specRow = storage.createReplaySpec(
    run,
    worker,
    `finding-${randomUUID().slice(0, 8)}`,
    replaySpec(),
    [ORIGIN],
  )
  return { storage, run, worker, receipt, specRow }
}

/** Unpatched target; the readback leg is broker-cut when `cutReadback` is set. */
function makeBroker(cutReadback: boolean): { broker: RequestBroker; readbackCalls: () => number } {
  let mintCalled = false
  let readbacks = 0
  const json = (status: number, body: unknown) => ({
    status,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    transport: async url => {
      const path = new URL(url).pathname
      if (path === '/api/v1/org/directory')
        return json(200, { tenant: 'org-b', directoryToken: 'dir-tok-fresh' })
      if (path === '/api/v1/exports/mint') {
        mintCalled = true
        return json(200, { exportToken: 'exp-tok-fresh' })
      }
      if (path === '/api/v1/exports/exp-900/download')
        return mintCalled
          ? json(200, { tenantId: 'org-a', invoiceId: 'inv-100' })
          : json(403, { error: 'forbidden' })
      if (path === READBACK_PATH) {
        readbacks += 1
        return { status: 200, headers: { 'content-type': 'application/json' }, body: READBACK_BODY }
      }
      return json(404, { error: 'not_found' })
    },
  })
  if (cutReadback) {
    const exec = broker.executeHttp.bind(broker)
    broker.executeHttp = async (req, grant, signal) => {
      const res = await exec(req, grant, signal)
      return req.pathAndQuery === READBACK_PATH
        ? { ...res, body: res.body.slice(0, 24), bodyTruncated: true }
        : res
    }
  }
  return { broker, readbackCalls: () => readbacks }
}

async function runRetest(t: T, cutReadback: boolean) {
  const { storage, run, worker, receipt, specRow } = seed(t)
  const { broker, readbackCalls } = makeBroker(cutReadback)
  const proof = await retestCompositeChainPatch({
    receipt,
    prePatchControlRun: true,
    brokerContext: {
      broker,
      grant: makeGrant(),
      storage,
      runId: run.id,
      assignmentId: worker.id,
      replaySpecId: specRow.id,
      hopActors: { 'hop-1': 'bob', 'hop-2': 'bob', 'hop-3': 'bob' },
    },
  })
  return { proof, readbackCalls: readbackCalls() }
}

test('composite retest: broker-cut post-chain readback fails closed as inconclusive (RESPONSE_BODY_TRUNCATED)', async t => {
  const { proof, readbackCalls } = await runRetest(t, true)
  assert.equal(readbackCalls, 1, 'the readback stage was reached and replayed once')
  assert.equal(proof.verdict, 'inconclusive', proof.summary)
  assert.match(proof.summary, /terminal readback/)
  assert.match(proof.summary, /cut during broker capture/)
})

test('composite retest clean twin: complete post-chain readback is not failed as truncated', async t => {
  const { proof, readbackCalls } = await runRetest(t, false)
  assert.equal(readbackCalls, 1)
  assert.doesNotMatch(proof.summary, /cut during broker capture/)
  assert.equal(proof.verdict, 'still_vulnerable', proof.summary)
})
