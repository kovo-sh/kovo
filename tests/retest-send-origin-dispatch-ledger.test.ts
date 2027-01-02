/**
 * c60: a retest prove send (Gate-6 trial / Verify-Fix replay, both through `sendBrokerProveHop`) opens a run-ledger
 * dispatch before the broker send. Without it every retest fact is placed by COMPLETION order (`serial_completion`)
 * because the ledger never sees two dispatches overlap, so concurrent retest sends (`Promise.all`, `kovo.burst`) hand
 * order consumers (`surelyBefore`) a fake host order.
 *
 * Real `RequestBroker` -> 127.0.0.1 target that holds the first-sent write until the second-sent read has been
 * answered: the write LANDS after the read but was SENT before it. Zero internal mocks.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { evidenceFactLog } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

async function heldWriteTarget(t: test.TestContext) {
  let releaseWrite: () => void = () => undefined
  const writeHeld = new Promise<void>(resolve => (releaseWrite = resolve))
  let writeArrived: () => void = () => undefined
  const writeSeen = new Promise<void>(resolve => (writeArrived = resolve))
  const srv = createServer((req, res) => {
    req.resume()
    if (req.method === 'POST') {
      writeArrived()
      void writeHeld.then(() => res.writeHead(200, { 'content-type': 'text/plain' }).end('w'))
      return
    }
    res.writeHead(200, { 'content-type': 'text/plain' }).end('r')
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
  return { origin: `http://127.0.0.1:${addr.port}`, writeSeen, releaseWrite }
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

test('concurrent Gate-6 retest sends carry dispatch marks, never completion order', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const target = await heldWriteTarget(t)
  const grant = grantFor(target.origin)
  const counters: string[] = []
  const deps = gate6ProveRetestDeps({
    runId: 'c60-run',
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    grant,
    artifact: buildPersistedProveArtifact({
      proof: {
        oracle: 'file_boundary',
        mode: 'archive_entry_traversal',
        script: "await kovo.probe(() => kovo.user('alice').fetch('/w'))",
        hypothesis: 'h',
      },
      targetOrigin: target.origin,
      personas: provePersonasOfGrant(grant),
      createdAt: Date.now(),
    }),
    sanitizedRepoDir: SOURCE_REPO_DIR,
    onCounter: name => counters.push(name),
  })
  const factLog = evidenceFactLog(deps.evidence)
  assert.ok(factLog, 'gate-6 retest binds a recorded fact log')
  const signal = AbortSignal.timeout(4_000)

  const write = deps.send(
    'alice',
    {
      method: 'POST',
      url: `${target.origin}/w`,
      body: 'x',
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    signal,
  )
  await target.writeSeen
  const read = await deps.send(
    'alice',
    {
      method: 'GET',
      url: `${target.origin}/r`,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    signal,
  )
  target.releaseWrite()
  const written = await write

  const ledger = originDispatchLedgerOf(factLog)
  assert.equal(
    ledger.mode,
    'concurrent_live',
    'overlapping retest sends are observed as concurrent',
  )
  const readFact = factLog.getExchange(read.headers['x-kovo-exchange-id']!)
  const writeFact = factLog.getExchange(written.headers['x-kovo-exchange-id']!)
  assert.ok(readFact && writeFact)
  assert.ok(writeFact.seq > readFact.seq, 'the write landed after the read')
  const writeStamp = ledger.dispatchStampOf(writeFact)
  assert.equal(writeStamp.kind, 'dispatched', 'the retest write carries its own dispatch mark')
  assert.ok(
    writeStamp.kind === 'dispatched' && writeStamp.afterSeq < readFact.seq,
    'the write is marked as sent before the read landed (never its completion order)',
  )
  assert.equal(ledger.dispatchStampOf(readFact).kind, 'dispatched')
  const marks = [
    ...[writeFact.runSentOrder, readFact.runSentOrder],
    ...[readFact.runDoneOrder, writeFact.runDoneOrder],
  ].map(Number)
  assert.ok(
    marks.every((m, i) => i === 0 || marks[i - 1]! < m),
    'the facts carry the straddle: write sent, read sent, read landed, write landed',
  )
  assert.deepEqual(ledger.unrecorded(), [], 'every retest dispatch closed on its fact')
  assert.deepEqual(counters, [], 'the real broker admits every retest hop at its quiesce barrier')
})
