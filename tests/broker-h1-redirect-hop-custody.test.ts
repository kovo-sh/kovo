/**
 * Proof (P1 candidate, broker-exchange-h1 `authorizeH1RedirectTarget`): a local-lab `shared_explore` POST that the
 * recon refusal admits (benign create) and is answered with a 307 to a destructive target must re-admit the redirect
 * target WITH the hop's `hopCustody`, so the production v9 grant (`buildV9Grant`) refuses the replayed write and the
 * lab never sees it. Clean twin: an `isolated_prove` hop's 307 replay stays approved and reaches the target.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { Run } from '../src/server/store.ts'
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

type ApprovalCall = { method: string; path: string; hopCustody: HopCustody | undefined }

/** The production v9 local-lab approver (mock host, as in `local-lab-recon-refusal.test.ts`), call-recorded. */
function labGrant(calls: ApprovalCall[]): Grant {
  const run = {
    id: 'run-lab',
    projectId: 'proj-lab',
    candidates: [{ id: 'c1', origin }],
    approved: ['c1'],
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
    status: 'running',
    scopeRevision: 1,
    maxRpsPerOrigin: 100,
  } as unknown as Run
  const host = {
    storage: {
      project: () => ({ environment: 'local-lab', tenantId: 't1' }),
      scopePolicy: () => ({}),
      run: () => run,
      worker: () => undefined,
      event: () => {},
    },
    canaryBroker: {},
    signal: new AbortController().signal,
    permitted: () => true,
  } as unknown as LiveRunGraph
  const approve = buildV9Grant(
    host,
    run,
    'asg-lab',
    new Map(),
    [],
    'prove_or_fork',
    UNTRACKED_DISPOSABLE_OBJECTS,
  ).isStateChangeApproved!
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    personas: new Map(),
    canRead: o => o === origin,
    audit: () => {},
    isStateChangeApproved: (o, method, path, context?: StateChangeApprovalContext) => {
      calls.push({ method, path, hopCustody: context?.hopCustody })
      return approve(o, method, path, context)
    },
  }
}

async function postWithCustody(hopCustody: HopCustody) {
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const calls: ApprovalCall[] = []
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    seen.length = 0
    try {
      const outcome = await broker
        .executeHttp(
          {
            origin,
            method: 'POST',
            pathAndQuery: '/api/entries',
            headers: { 'Content-Type': 'application/json' },
            body: '{"id":"org_1"}',
            hopCustody,
            egress: { plane: 'script_http', roundId: null },
          },
          labGrant(calls),
          AbortSignal.timeout(5_000),
        )
        .then(
          r => ({ ok: true as const, status: r.status }),
          (e: unknown) => ({ ok: false as const, error: String(e) }),
        )
      return { outcome, calls, wire: [...seen] }
    } finally {
      await broker.closeTransport()
    }
  })
}

describe('H1 307/308 state-changing redirect re-admission keeps hop custody', () => {
  test('shared_explore: the 307 target re-admission carries hopCustody and the destructive replay is refused', async () => {
    const { calls, wire } = await postWithCustody('shared_explore')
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

  test('clean twin: isolated_prove 307 replay stays approved and reaches the target', async () => {
    const { outcome, wire } = await postWithCustody('isolated_prove')
    assert.equal(outcome.ok, true, JSON.stringify(outcome))
    assert.deepEqual(wire, ['POST /api/entries', `POST ${DESTRUCTIVE_TARGET}`])
  })
})
