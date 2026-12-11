/**
 * Replay-confirmed finding identity binds the decoded protocol operation (shared Operation IR decoder), not just
 * `METHOD path`: two distinct GraphQL mutations confirmed on one `POST /graphql` keep distinct fingerprints and rows,
 * and a replay-confirmed row hashes identically to its `FindingSink` twin for the same operation. REST clean twins
 * stay byte-identical to the legacy `(origin, cwe, category, endpoint, method)` fingerprint and still dedupe.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { computeFindingFingerprint } from '../src/server/core/dedup/finding-fingerprint.ts'
import type { ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { buildConfirmedProbeReplaySpec } from '../src/server/verify/confirmed-finding-copy.ts'
import { bindConfirmedFindingIdentity } from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CWE = 'CWE-639'
const CATEGORY = 'idor'
const VULN_CLASS = 'idor'

const CONFIRMED_FEEDBACK: InlineVerifyFeedback = {
  verdict: 'confirmed',
  controlPassed: true,
  assertionSummary: { observed: 'cross-tenant 200', expected: 'confirmation' },
  stepStatuses: [{ id: 'proof_1', role: 'probe', status: 200, bodyLen: 12 }],
  retriesRemaining: 0,
}

type ReplayArg = Parameters<typeof bindConfirmedFindingIdentity>[2]

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-replay-op-identity-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'verification', run.candidates[0]!, 'identity', 'test')
  const { sink } = createRecordingFindingSink({ storage, run, assignment })
  return { storage, run, assignment, sink }
}

function receiptRow(method: string, pathAndQuery: string): ReplayProofReceiptRow {
  return {
    receipt: {
      vulnClass: VULN_CLASS,
      target: { origin: ORIGIN, method, pathAndQuery },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'cross-tenant write',
    },
    verification: {
      confirmed: true,
      vulnClass: VULN_CLASS,
      rule: `kernel:${VULN_CLASS}`,
      reason: 'confirmed',
      observed: 'confirmed',
      expected: 'confirmed',
    },
  }
}

function chainSpec(
  method: 'GET' | 'POST',
  pathAndQuery: string,
  jsonBody?: unknown,
): DeclarativeReplaySpec {
  const base = buildConfirmedProbeReplaySpec({
    origin: ORIGIN,
    method,
    pathAndQuery,
    stepDescription: `${method} ${pathAndQuery}`,
    title: `Cross-tenant operation on ${method} ${pathAndQuery}`,
    category: CATEGORY,
    cwe: CWE,
    severity: 'high',
    severityRationale: 'Confirmed by host custody.',
    impact: 'Cross-tenant write.',
    remediation: 'Enforce object ownership.',
    recheckInstructions: 'Re-run differential verification.',
  })
  if (base.kind !== 'http_chain') throw new Error('expected http_chain')
  return {
    ...base,
    steps: base.steps.map(s => ({
      ...s,
      request: {
        ...s.request,
        headers: { 'content-type': 'application/json' },
        ...(jsonBody !== undefined ? { jsonBody } : {}),
      },
    })),
  }
}

const gqlBody = (field: string) => ({ query: `mutation { ${field}(id: "p1") { id } }` })

function replayOf(method: string, pathAndQuery: string): ReplayArg {
  return {
    receipt: { mode: 'strict', ...receiptRow(method, pathAndQuery) },
    exchanges: [],
    evidencePayload: {},
  } as unknown as ReplayArg
}

function baseFinding(): Finding {
  return {
    id: randomUUID(),
    origin: ORIGIN,
    title: 'placeholder',
    status: 'confirmed',
    severity: 'high',
    category: CATEGORY,
    cwe: CWE,
    reason: 'confirmed',
    remediation: 'Enforce object ownership.',
    evidenceIds: [],
    scopeRevision: 1,
    confidence: 'high',
    verificationTier: 'runtime_confirmed',
    findingKind: 'multi_step_chain',
  }
}

function bind(spec: DeclarativeReplaySpec, method: string, path: string): Finding {
  return bindConfirmedFindingIdentity(baseFinding(), spec, replayOf(method, path))
}

test('distinct GraphQL operations on one POST /graphql bind distinct replay-confirmed fingerprints', () => {
  const a = bind(chainSpec('POST', '/graphql', gqlBody('deleteProject')), 'POST', '/graphql')
  const b = bind(chainSpec('POST', '/graphql', gqlBody('renameProject')), 'POST', '/graphql')
  assert.ok(a.fingerprintHash && b.fingerprintHash)
  assert.notEqual(
    a.fingerprintHash,
    b.fingerprintHash,
    'distinct operations must not share one fingerprint',
  )
  const expectedA = computeFindingFingerprint({
    origin: ORIGIN,
    cwe: CWE,
    category: CATEGORY,
    endpoint: '/graphql',
    method: 'POST',
    opId: 'gql:mutation:deleteProject',
  }).hash
  assert.equal(a.fingerprintHash, expectedA, 'bound hash carries the decoded protocol opId')
  // Clean positive: the SAME operation confirmed twice still binds one identity (dedup keeps working).
  const a2 = bind(chainSpec('POST', '/graphql', gqlBody('deleteProject')), 'POST', '/graphql')
  assert.equal(a2.fingerprintHash, a.fingerprintHash)
})

test('REST clean twin keeps the legacy byte-identical fingerprint', () => {
  const rest = bind(
    chainSpec('POST', '/api/projects/42', { name: 'x' }),
    'POST',
    '/api/projects/42',
  )
  const legacy = computeFindingFingerprint({
    origin: ORIGIN,
    cwe: CWE,
    category: CATEGORY,
    endpoint: '/api/projects/42',
    method: 'POST',
  }).hash
  assert.equal(rest.fingerprintHash, legacy)
  const other = bind(chainSpec('POST', '/api/teams/42', { name: 'x' }), 'POST', '/api/teams/42')
  assert.notEqual(other.fingerprintHash, rest.fingerprintHash)
})

test('replay-confirmed row hashes identically to its FindingSink twin for the same operation', async t => {
  const { storage, run, sink } = await harness(t)
  const spec = chainSpec('POST', '/graphql', gqlBody('deleteProject'))
  const ref = sink.confirm({
    kind: 'kernel',
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    opId: 'gql:mutation:deleteProject',
    vulnClass: VULN_CLASS,
    sourceOrigins: [ORIGIN],
    receipt: receiptRow('POST', '/graphql'),
    artifact: { title: 'kernel', payload: {} },
    replaySpec: spec,
    finding: {
      title: spec.title,
      status: 'confirmed',
      severity: spec.severity,
      reason: 'confirmed',
      remediation: spec.remediation,
      category: CATEGORY,
      cwe: CWE,
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  })
  const sinkRow = storage.queryFindings(run.id, {
    id: ref.findingId,
    includeSuperseded: true,
    limit: 1,
  })[0]
  assert.ok(sinkRow?.fingerprintHash)
  const bound = bind(spec, 'POST', '/graphql')
  assert.equal(
    bound.fingerprintHash,
    sinkRow.fingerprintHash,
    'one operation must not split into two identities',
  )
})

test('two replay-confirmed GraphQL operations persist as two chain rows; the same operation still merges', async t => {
  const { storage, run, assignment } = await harness(t)
  const persist = (spec: DeclarativeReplaySpec): string => {
    const bound = bind(spec, 'POST', '/graphql')
    const specRow = storage.createReplaySpec(run, assignment, bound.id, spec, [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: CONFIRMED_FEEDBACK,
    })
    const result = storage.upsertChainFinding(run, run.candidates[0]!.id, bound, specRow.id, [
      ORIGIN,
    ])
    return (result as { id?: string } | undefined)?.id ?? bound.id
  }
  persist(chainSpec('POST', '/graphql', gqlBody('deleteProject')))
  persist(chainSpec('POST', '/graphql', gqlBody('renameProject')))
  const live = () =>
    storage.queryFindings(run.id, { limit: 50 }).filter(f => !f.supersededByFindingId)
  assert.equal(live().length, 2, 'distinct confirmed operations must not merge into one row')
  persist(chainSpec('POST', '/graphql', gqlBody('deleteProject')))
  assert.equal(live().length, 2, 'a repeat confirmation of the same operation still dedupes')
})

test('bodyless spec steps bind the opId from the replayed wire exchange; a clipped body never decodes', () => {
  const spec = chainSpec('POST', '/graphql')
  const exchange = (field: string, truncated: boolean) => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    reqHeaders: { 'content-type': 'application/json' },
    reqBody: { text: JSON.stringify(gqlBody(field)), wireBytes: 64, truncated },
  })
  const withExchange = (field: string, truncated = false): Finding =>
    bindConfirmedFindingIdentity(baseFinding(), spec, {
      ...(replayOf('POST', '/graphql') as object),
      exchanges: [exchange(field, truncated)],
    } as unknown as ReplayArg)
  const a = withExchange('deleteProject')
  const b = withExchange('renameProject')
  assert.notEqual(a.fingerprintHash, b.fingerprintHash)
  assert.equal(
    a.fingerprintHash,
    computeFindingFingerprint({
      origin: ORIGIN,
      cwe: CWE,
      category: CATEGORY,
      endpoint: '/graphql',
      method: 'POST',
      opId: 'gql:mutation:deleteProject',
    }).hash,
  )
  const clipped = withExchange('deleteProject', true)
  assert.equal(
    clipped.fingerprintHash,
    computeFindingFingerprint({
      origin: ORIGIN,
      cwe: CWE,
      category: CATEGORY,
      endpoint: '/graphql',
      method: 'POST',
    }).hash,
    'a truncated body falls back to the operation-less key, never a guessed opId',
  )
})
