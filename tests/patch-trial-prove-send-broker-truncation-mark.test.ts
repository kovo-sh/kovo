/**
 * Gate-6 retest send port (`gate6ProveRetestDeps` -> `brokerProveSend`) must carry the broker's response-size cut
 * (`bodyTruncated`) the same way the live seam bridge does (`seam-runtime-assembly.ts` `toRuntimeResponse`): the
 * reserved `x-kovo-truncated` mark on the script-facing headers AND on the recorded fact the seal reads, so a cut
 * capture never credits a verdict. Real `RequestBroker` -> 127.0.0.1 target streaming a chunked (no Content-Length)
 * body past the broker's default cap, plus a whole-body clean twin that must keep crediting (< 5s).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const EVIDENCE_PAST_CUT = 'victim-record-marker-7f3a'

/** `/big` streams past the default cap before sending the evidence; `/small` is a whole JSON body. */
async function cutTarget(t: test.TestContext) {
  const srv = createServer((req, res) => {
    if (req.url === '/small') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ items: [EVIDENCE_PAST_CUT] }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' }) // chunked: no Content-Length
    res.write('{"pad":"')
    const chunk = 'a'.repeat(64 * 1024)
    for (let sent = 0; sent <= defaultMaxBodyBytes; sent += chunk.length) res.write(chunk)
    res.end(`","items":["${EVIDENCE_PAST_CUT}"]}`)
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
  return `http://127.0.0.1:${addr.port}`
}

function persona(origin: string, handle: string, tenantRef: string): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
  }
}

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map([
      ['alice', persona(origin, 'alice', 'org-a')],
      ['bob', persona(origin, 'bob', 'org-b')],
    ]),
  }
}

function artifactFor(origin: string, grant: Grant): PersistedProveArtifact {
  return buildPersistedProveArtifact({
    proof: {
      oracle: 'tenancy_canary',
      script: `await kovo.control('variant', () => kovo.user('bob').fetch('/big'))`,
      hypothesis: 'list endpoint is not tenant-scoped',
    },
    targetOrigin: origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
}

async function gate6Send(origin: string, path: string) {
  const grant = grantFor(origin)
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const brokerCuts: boolean[] = []
  const realExecute = broker.executeHttp.bind(broker)
  broker.executeHttp = async (...args: Parameters<RequestBroker['executeHttp']>) => {
    const res = await realExecute(...args)
    brokerCuts.push(res.bodyTruncated)
    return res
  }
  const deps = gate6ProveRetestDeps({
    runId: 'g6-trunc',
    broker,
    grant,
    artifact: artifactFor(origin, grant),
    sanitizedRepoDir: SOURCE_REPO_DIR,
  })
  assert.equal(deps.evidence.kind, 'recorded')
  if (deps.evidence.kind !== 'recorded') throw new Error('unreachable')
  const res = await deps.send(
    'bob',
    {
      method: 'GET',
      url: `${origin}${path}`,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    AbortSignal.timeout(4_000),
  )
  const exchangeId = res.headers['x-kovo-exchange-id']
  assert.ok(exchangeId, 'exchange id stamped')
  const sealed = sealHostFactEvidence(deps.evidence.factLog, null)
  return { res, brokerCuts, credits: assessHostFactCredit(sealed, exchangeId) }
}

describe('Gate-6 prove send port: broker response-size cut is never read as a complete body', () => {
  test('a chunked body cut at the broker cap carries the truncation mark and never credits', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const origin = await cutTarget(t)
    const { res, brokerCuts, credits } = await gate6Send(origin, '/big')
    assert.deepEqual(brokerCuts, [true], 'precondition: the broker cut the body at its cap')
    assert.ok(!res.body.includes(EVIDENCE_PAST_CUT), 'precondition: evidence lies past the cut')
    assert.equal(res.headers['x-kovo-truncated'], '1', 'script-facing view must mark the cut')
    assert.equal(credits, false, 'sealed fact of a cut capture must never credit a verdict')
  })

  test('clean twin: a whole body stays unmarked and credits', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const origin = await cutTarget(t)
    const { res, brokerCuts, credits } = await gate6Send(origin, '/small')
    assert.deepEqual(brokerCuts, [false])
    assert.ok(res.body.includes(EVIDENCE_PAST_CUT))
    assert.equal(res.headers['x-kovo-truncated'], undefined)
    assert.equal(credits, true)
  })
})
