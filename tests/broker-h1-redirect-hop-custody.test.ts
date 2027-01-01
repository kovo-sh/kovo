/**
 * Proof (P1 candidate, broker-exchange-h1 `authorizeH1RedirectTarget`): a local-lab `shared_explore` POST that the
 * recon refusal admits (benign create) and is answered with a 307 to a destructive target must re-admit the redirect
 * target WITH the hop's `hopCustody`, so the production v9 grant (`buildV9Grant`) refuses the replayed write and the
 * lab never sees it. Clean twin: an `isolated_prove` hop's 307 replay stays approved and reaches the target.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { realGrant } from './helpers/real-grant.ts'
import { withEnv } from './helpers/with-env.ts'

const DESTRUCTIVE_TARGET = '/api/rpc/organisation.delete'
const seen: string[] = []
let origin = ''

const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.resume()
  req.on('end', () => {
    const path = req.url ?? '/'
    seen.push(`${req.method} ${path}`)
    if (path === '/api/entries') {
      res.writeHead(307, { location: DESTRUCTIVE_TARGET }).end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
})

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

type ApprovalCall = {
  method: string
  path: string
  hopCustody: StateChangeApprovalContext['hopCustody']
}

/** One `POST /api/entries` under the production grant of a local-lab run; each approver question is recorded. */
async function postWithCustody(t: TestContext, hopCustody: HopCustody, capabilityTier: 2 | 3 = 3) {
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const calls: ApprovalCall[] = []
    const { grant: real, broker, run } = realGrant(t, { origins: [origin], capabilityTier })
    const approve = real.isStateChangeApproved
    assert.ok(approve)
    const grant: Grant = Object.create(real, {
      isStateChangeApproved: {
        value: ((o, method, path, context) => {
          calls.push({ method, path, hopCustody: context?.hopCustody })
          return approve(o, method, path, context)
        }) satisfies typeof approve,
      },
    })
    seen.length = 0
    const outcome = await broker
      .executeHttp(
        {
          origin,
          method: 'POST',
          pathAndQuery: '/api/entries',
          headers: { 'Content-Type': 'application/json' },
          body: '{"id":"org_1"}',
          runId: run.id,
          hopCustody,
          egress: { plane: 'script_http', roundId: null },
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      .then(
        r => ({ ok: true as const, status: r.status }),
        (e: unknown) => ({ ok: false as const, error: String(e) }),
      )
    return { outcome, calls, wire: [...seen] }
  })
}

describe('H1 307/308 state-changing redirect re-admission keeps hop custody', () => {
  test('shared_explore: the 307 target re-admission carries hopCustody and the destructive replay is refused', async t => {
    const { calls, wire } = await postWithCustody(t, 'shared_explore')
    const redirectCall = calls.find(c => c.path === DESTRUCTIVE_TARGET)
    assert.ok(redirectCall, `redirect target was re-admitted (calls: ${JSON.stringify(calls)})`)
    assert.equal(
      redirectCall.hopCustody,
      'shared_explore',
      'redirect re-admission must carry the hop custody',
    )
    assert.deepEqual(
      wire,
      ['POST /api/entries'],
      'the destructive redirect target never reaches the lab',
    )
  })

  test('clean twin: isolated_prove 307 replay stays approved and reaches the target', async t => {
    const { outcome, wire } = await postWithCustody(t, 'isolated_prove')
    assert.equal(outcome.ok, true, JSON.stringify(outcome))
    assert.deepEqual(wire, ['POST /api/entries', `POST ${DESTRUCTIVE_TARGET}`])
  })

  test('tier 2: the POST default refuses the same replay, and its isolated twin reaches the target', async t => {
    const shared = await postWithCustody(t, 'shared_explore', 2)
    assert.deepEqual(shared.wire, ['POST /api/entries'], JSON.stringify(shared.outcome))
    const isolated = await postWithCustody(t, 'isolated_prove', 2)
    assert.equal(isolated.outcome.ok, true, JSON.stringify(isolated.outcome))
    assert.deepEqual(isolated.wire, ['POST /api/entries', `POST ${DESTRUCTIVE_TARGET}`])
  })
})
