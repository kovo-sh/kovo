/**
 * Proof (P1 candidate 7, `broker-truncation-read-as-complete`): the Verify-Fix replay retest send
 * (`retestPersistedProveArtifact` -> `brokerProveSend`) must carry the broker's response-size cut onto the hop it records
 * and returns, exactly as the live seam does (`bodyTruncatedMark` -> reserved `x-kovo-truncated` header). The kernel
 * seal (`recordedResponseBody`) only fails closed on that header, so a cut capture recorded without it is sealed as a
 * complete body and the oracle decides presence / absence on a prefix.
 *
 * Real `RequestBroker` -> 127.0.0.1 target streaming a chunked (no `Content-Length`) body above the broker's default
 * cap. The clean twin must record no mark and the script must read the body as whole.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import type { VerifyReplaySpecParams } from '../src/server/verify/replay/replay-verifier.ts'
import { withEnv } from './helpers/with-env.ts'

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

/** Run the replay retest over the target and capture every fact the retest's own fact log recorded. */
async function retestOver(t: test.TestContext, size: number) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const target = await reportTarget(t, size)
  const grant = grantFor(target.origin)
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
  const row = proveArtifactStorageRow(artifact)
  const recorded: HostExchangeFact[] = []
  const original = HostFactLog.prototype.recordBrokerExchange
  t.mock.method(
    HostFactLog.prototype,
    'recordBrokerExchange',
    function (this: HostFactLog, ...args: Parameters<typeof original>) {
      const fact = original.apply(this, args)
      recorded.push(fact)
      return fact
    },
  )
  const params: VerifyReplaySpecParams = {
    spec: { kind: 'http_chain', origin: target.origin, steps: [] },
    broker: new RequestBroker({ rejectUnauthorized: false }),
    backend: {} as WorkerBackend,
    grant,
    signal: AbortSignal.timeout(4_000),
    storage: { findingsRepo: { proveArtifact: () => row } } as unknown as Store,
    runId: 'retest-broker-cut',
    findingId: 'finding-broker-cut',
  }
  const out = await retestPersistedProveArtifact(params)
  assert.ok(out, 'artifact loaded')
  const brokerReport = out.replay.exchanges.find(x => x.pathAndQuery === '/report')
  const factReport = recorded.find(f => f.pathAndQuery === '/report')
  const why = JSON.stringify([target.seen, out.verdict, out.replay.evidencePayload])
  assert.ok(brokerReport && factReport, `report hop recorded: ${why}`)
  return { brokerReport, factReport, seen: target.seen }
}

const markOf = (headers: Readonly<Record<string, string>>): string | undefined =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === 'x-kovo-truncated')?.[1]

describe('replay retest send: broker response-size cut reaches the fact log and the script', () => {
  test('cut chunked body: recorded hop carries the reserved truncation mark; script sees bodyTruncated', async t => {
    const { brokerReport, factReport, seen } = await retestOver(t, CUT_BYTES)
    // Precondition: the broker itself cut the capture.
    assert.equal(brokerReport.bodyTruncated, true, 'broker cut the over-cap chunked body')
    assert.ok((factReport.rawResponseBody ?? '').length < CUT_BYTES, 'fact log holds a prefix only')
    // The seal fails closed only on the reserved header: the recorded prefix must carry it, and the script's
    // response view (`bodyTruncated`) must report the cut, as on the live seam.
    assert.deepEqual(
      {
        factLogMarked: markOf(factReport.responseHeaders) !== undefined,
        scriptSawCut: seen.includes('/signal/cut'),
      },
      { factLogMarked: true, scriptSawCut: true },
      `cut prefix recorded/returned as complete: ${JSON.stringify([factReport.responseHeaders, seen])}`,
    )
  })

  test('clean twin: whole body records no mark and the script reads it as whole', async t => {
    const { brokerReport, factReport, seen } = await retestOver(t, WHOLE_BYTES)
    assert.equal(brokerReport.bodyTruncated, false)
    assert.equal(factReport.rawResponseBody?.length, WHOLE_BYTES)
    assert.equal(markOf(factReport.responseHeaders), undefined)
    assert.ok(seen.includes('/signal/whole'), JSON.stringify(seen))
  })
})
