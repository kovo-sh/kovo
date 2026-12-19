/**
 * `retestReplaySpec` (Verify-Fix / Gate-6 entry point) re-executes a finding's persisted prove artifact through
 * `retestProveScript` over a real `RequestBroker` send to a 127.0.0.1 target (< 5s): `reproduced` on the vulnerable
 * handler, `fixed` after an in-memory patch, `inconclusive` on persona-binding drift. A legacy pre-C42 record (no
 * artifact) is `inconclusive` with zero egress, and so is an artifact whose origin left the approved scope.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

// Script body only routes host-minted handles; the host owns every operand value.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

async function loopbackTarget(t: test.TestContext) {
  const state = { patched: false, hits: 0 }
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    if (url.pathname !== '/rows') return void res.writeHead(404).end()
    state.hits += 1
    const raw = url.searchParams.get('id') ?? ''
    // Vulnerable: the filter evaluates an equality embedded in the parameter. Patched: the id is a bound literal.
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const matches = state.patched ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, state }
}

function persona(origin: string, roleLabel: string): ResolvedPersona {
  return {
    id: 'p-alice',
    handle: 'alice',
    roleLabel,
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: 'Bearer tok-alice',
    canaryMarkers: [],
  }
}

function grantFor(origin: string, roleLabel: string, audits: string[]): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: (kind, o) => void (kind === 'denied' && audits.push(o)),
    personas: new Map([['alice', persona(origin, roleLabel)]]),
  }
}

test('retestReplaySpec re-executes the persisted prove artifact: reproduced -> fixed, drift and legacy fail closed', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const target = await loopbackTarget(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-replay-prove-retest-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: [target.origin],
    environment: 'local-lab',
  })
  const audits: string[] = []
  const grant = grantFor(target.origin, 'member', audits)
  const findingId = randomUUID()
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: PROOF_SCRIPT,
      hypothesis: 'embedded equality',
    },
    targetOrigin: target.origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))

  const recorded: string[] = []
  const params = (g: Grant, id: string) => ({
    spec: { kind: 'http_chain', origin: target.origin, steps: [] },
    broker: new RequestBroker({ rejectUnauthorized: false }),
    backend: {} as WorkerBackend,
    grant: g,
    signal: AbortSignal.timeout(4_000),
    storage,
    runId,
    findingId: id,
    onExchange: () => {
      const exchangeId = `ex-${recorded.length + 1}`
      recorded.push(exchangeId)
      return exchangeId
    },
  })

  const reproduced = await retestReplaySpec(params(grant, findingId))
  assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced.replay.outcome))
  assert.equal(reproduced.replay.verdict, 'confirmed')
  assert.equal(reproduced.replay.evidencePayload.kind, 'prove_artifact')
  assert.ok(reproduced.replay.exchangeIds.length >= 3)
  assert.deepEqual(reproduced.replay.exchangeIds, recorded)

  target.state.patched = true
  const fixed = await retestReplaySpec(params(grant, findingId))
  assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed.replay.outcome))
  assert.equal(fixed.replay.verdict, 'dismissed')
  assert.match(String(fixed.replay.evidencePayload.reasonCode), /^kernel_refuted:/)

  // The bound persona's role changed since confirmation: never `fixed`.
  const drift = await retestReplaySpec(params(grantFor(target.origin, 'admin', audits), findingId))
  assert.equal(drift.verdict, 'inconclusive')
  assert.equal(drift.replay.evidencePayload.reasonCode, 'role_binding_drift')

  // Legacy pre-C42 record: no artifact -> inconclusive, zero egress.
  const hitsBefore = target.state.hits
  const legacy = await retestReplaySpec(params(grant, randomUUID()))
  assert.equal(legacy.verdict, 'inconclusive')
  assert.equal(legacy.replay.evidencePayload.retired, true)
  assert.match(legacy.replay.outcome.reason ?? '', /^legacy_record_without_prove_artifact/)
  assert.equal(target.state.hits, hitsBefore)

  // The artifact's origin is no longer approved: inconclusive + audited denial, zero egress.
  const outOfScope = await retestReplaySpec(params({ ...grant, canRead: () => false }, findingId))
  assert.equal(outOfScope.verdict, 'inconclusive')
  assert.equal(outOfScope.replay.evidencePayload.reasonCode, 'origin_out_of_scope')
  assert.deepEqual(audits, [target.origin])
  assert.equal(target.state.hits, hitsBefore)
})
