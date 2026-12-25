/**
 * Proof (P1 candidate 7, `broker-truncation-read-as-complete`): the Verify-Fix replay retest send
 * (`retestPersistedProveArtifact` -> `brokerProveSend`) must carry the broker's response-size cut onto the hop it records
 * and returns, exactly as the live seam does (`bodyTruncatedMark` -> reserved `x-kovo-truncated` header). The kernel
 * seal (`recordedResponseBody`) only fails closed on that header, so a cut capture recorded without it is sealed as a
 * complete body and the oracle decides presence / absence on a prefix.
 *
 * Real `RequestBroker` -> 127.0.0.1 target streaming a chunked (no `Content-Length`) body above the broker's default
 * cap, a real primed `Store` serving the persisted artifact, and zero internal mocks: the retest's own fact log is
 * read through the ONE send tail it records with (`sendBrokerProveHop` into
 * `retestFactLogOf(grant)`). The clean twin must record no mark and the script must read the body as whole.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  provePersonasOfGrant,
  retestFactLogOf,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import type { VerifyReplaySpecParams } from '../src/server/verify/replay/replay-verifier.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const CUT_BYTES = defaultMaxBodyBytes + 1
const WHOLE_BYTES = 4 * 1024

/** The script reports what its response view says about the cut through a follow-up hop the target observes. */
const SCRIPT = `
const r = (await kovo.diff({ probe: () => kovo.http('alice', '/report') })).probe
kovo.bind({ benignControl: await kovo.http('alice', r.bodyTruncated ? '/signal/cut' : '/signal/whole') })
`

async function reportTarget(t: test.TestContext, size: number) {
  const seen: string[] = []
  const srv = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname
    seen.push(path)
    if (path !== '/report')
      return void res.writeHead(200, { 'content-type': 'text/plain' }).end('ok')
    // Chunked transfer, no Content-Length: the broker cannot learn the full length before it cuts.
    res.writeHead(200, { 'content-type': 'text/plain' })
    const chunk = 'r'.repeat(64 * 1024)
    let sent = 0
    const pump = (): void => {
      while (sent < size) {
        const part = chunk.slice(0, Math.min(chunk.length, size - sent))
        sent += part.length
        if (!res.write(part)) return void res.once('drain', pump)
      }
      res.end()
    }
    pump()
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, seen }
}

function grantFor(origin: string): Grant {
  const alice: ResolvedPersona = {
    id: 'p-alice',
    handle: 'alice',
    roleLabel: 'member',
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: 'tok-alice',
    canaryMarkers: [],
  }
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map([['alice', alice]]),
  }
}

/** A retest never execs a sandbox worker: the Docker exec boundary fails loudly if anything reaches it. */
const NO_EXEC_BACKEND: WorkerBackend = {
  run: () => Promise.reject(new Error('replay retest must not reach the worker exec boundary')),
  openSession: () => Promise.reject(new Error('replay retest must not open a worker session')),
}

/** Run the replay retest over the target with the artifact persisted in a real primed `Store`. */
async function retestOver(t: test.TestContext, size: number) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const target = await reportTarget(t, size)
  const grant = grantFor(target.origin)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-broker-cut-'))
  const storage = openPrimedStore(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: [target.origin],
    environment: 'local-lab',
  })
  const findingId = randomUUID()
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'file_boundary',
      mode: 'archive_entry_traversal',
      script: SCRIPT,
      hypothesis: 'report body read in full',
    },
    targetOrigin: target.origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const params: VerifyReplaySpecParams = {
    spec: { kind: 'http_chain', origin: target.origin, steps: [] },
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    backend: NO_EXEC_BACKEND,
    grant,
    signal: AbortSignal.timeout(4_000),
    storage,
    runId,
    findingId,
  }
  const out = await retestPersistedProveArtifact(params)
  assert.ok(out, 'artifact loaded')
  const brokerReport = out.replay.exchanges.find(x => x.pathAndQuery === '/report')
  const why = JSON.stringify([target.seen, out.verdict, out.replay.evidencePayload])
  assert.ok(brokerReport, `report hop recorded: ${why}`)
  return { brokerReport, seen: target.seen, origin: target.origin, grant }
}

/**
 * The retest send tail over the same target: the persona's `/report` hop through the real broker, recorded by
 * `sendBrokerProveHop` into the retest's own fact log (`retestFactLogOf`), read back by exchange id.
 */
async function recordReportHop(origin: string, grant: ReturnType<typeof grantFor>) {
  const factLog = retestFactLogOf(grant)
  const brokerRequest = {
    origin,
    method: 'GET' as const,
    pathAndQuery: '/report',
    headers: {},
    persona: 'alice',
    followRedirects: false,
    hopCustody: 'host_choreography' as const,
    egress: { plane: 'script_http', roundId: null } as const,
  }
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const view = await sendBrokerProveHop({
    factLog,
    exchangeIdOf: () => 'retest-broker-cut:rt:x1',
    scriptRequest: {
      method: 'GET',
      url: `${origin}/report`,
      round: { kind: 'no_round', reason: 'test' },
    },
    brokerRequest,
    execute: req => broker.executeHttp(req, grant, AbortSignal.timeout(4_000)),
    grant,
    actorTenant: 'org-a',
    onRecordedUnadmitted: () => undefined,
    onWireBodyRecorded: () => undefined,
  })
  const fact = factLog.getExchange('retest-broker-cut:rt:x1')
  assert.ok(fact, 'report hop recorded in the retest fact log')
  return { fact, view }
}

const markOf = (headers: Readonly<Record<string, string>>): string | undefined =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === 'x-kovo-truncated')?.[1]

describe('replay retest send: broker response-size cut reaches the fact log and the script', () => {
  test('cut chunked body: recorded hop carries the reserved truncation mark; script sees bodyTruncated', async t => {
    const { brokerReport, seen, origin, grant } = await retestOver(t, CUT_BYTES)
    const { fact: factReport, view } = await recordReportHop(origin, grant)
    // Precondition: the broker itself cut the capture.
    assert.equal(brokerReport.bodyTruncated, true, 'broker cut the over-cap chunked body')
    assert.ok((factReport.rawResponseBody ?? '').length < CUT_BYTES, 'fact log holds a prefix only')
    // The seal fails closed only on the reserved header: the recorded prefix must carry it, and the script's
    // response view (`bodyTruncated`) must report the cut, as on the live seam.
    assert.deepEqual(
      {
        factLogMarked: markOf(factReport.responseHeaders) !== undefined,
        viewMarked: markOf(view.headers) !== undefined,
        scriptSawCut: seen.includes('/signal/cut'),
      },
      { factLogMarked: true, viewMarked: true, scriptSawCut: true },
      `cut prefix recorded/returned as complete: ${JSON.stringify([factReport.responseHeaders, seen])}`,
    )
  })

  test('clean twin: whole body records no mark and the script reads it as whole', async t => {
    const { brokerReport, seen, origin, grant } = await retestOver(t, WHOLE_BYTES)
    const { fact: factReport, view } = await recordReportHop(origin, grant)
    assert.equal(brokerReport.bodyTruncated, false)
    assert.equal(markOf(view.headers), undefined)
    assert.equal(factReport.rawResponseBody?.length, WHOLE_BYTES)
    assert.equal(markOf(factReport.responseHeaders), undefined)
    assert.ok(seen.includes('/signal/whole'), JSON.stringify(seen))
  })
})
