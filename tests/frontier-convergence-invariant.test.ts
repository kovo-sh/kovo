/**
 * Open work converges (Rung 1, `$0`, no internal mocks): one verdict of the real prover closes access control on its
 * operation, and whom it did not judge stays a raw fact there. Real prove host, kernel and lab copies over 127.0.0.1, the run's own surface ledger, the
 * list the Root is shown (`unproved_served_claims`) and the run counter `frontier.sealed_still_open`. No verdict is made up.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { recordFrontierConvergence } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  crossScript,
  openAuthzLab,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  type AuthzLoopbackLab,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { rootCaller } from './helpers/route-hops.ts'

useAuthzLoopbackHost()

const REPORT = 'GET /api/reports/:id'
/** The spelling a `raw_path` guard lets through: the ledger keeps it as an operation of its own. */
const ENCODED_REPORT = 'GET /api/%72eports/:id'
const SWAPPED: Readonly<Record<string, Who>> = { olga: 'mia', mia: 'olga' }

async function scan(t: TestContext, setup: Pick<AuthzLoopbackLab, 'guard' | 'universe' | 'serve'>) {
  const lab = await openAuthzLab({ ...setup, tenants: TWO_WORKSPACES })
  t.after(lab.close)
  const { rt, target } = lab
  const adapter = new RunSurfaceAdapter({
    ...{ target, ledger: rt.surfaceLedger, counter: () => {}, onAnomaly: () => {} },
    personas: rt.personas ?? [],
  })
  t.after(rt.hopTap.subscribe(hop => adapter.recordHop(hop)))
  const monitor = new OriginLivenessMonitor({
    ...{ target, onLost: () => {}, counter: () => {} },
    awaitRecovery: () => new Promise(() => {}),
  })
  t.after(() => monitor.dispose())
  const { kernel } = realRoundLedger(rt, target, () => {}, adapter, monitor).rounds.runtimeFor('w1')
  let proofs = 0
  return {
    /** `attacker` asks for the other one's report. */
    prove: (attacker: Who, script = crossScript(false).replaceAll('%72eports', 'reports')) =>
      kernel.runProofScript({
        oracle: 'cross_tenant_read',
        script: attacker === 'mia' ? script : script.replaceAll(/olga|mia/g, who => SWAPPED[who]!),
        roundId: `w1:p${++proofs}`,
        caller: rootCaller(),
      }),
    /** Who is owed an access-control verdict there, whether its listed claim names `authz`, and whom none judged. */
    owed: (operation = REPORT) => {
      const tally = adapter.tally()
      const row = tally.open.find(r => `${r.method} ${r.pathTemplate}` === operation)
      const claim =
        rootOpenWorkOf(tally, [], [], NO_PROVES).unproved_served_claims.get(operation) ?? ''
      const isListed = /^\([^)]*\bauthz\b/.test(claim)
      assert.equal(row?.outstandingProofFamilies.includes('authz') === true, isListed, claim)
      return {
        personas: [...new Set(row?.servedOwners.map(o => o.prober))].toSorted(),
        authz: isListed,
        unjudged: (row?.accessOpen ?? []).map(f => f.persona).toSorted(),
      }
    },
    /** What the run records as it ends. */
    counters: () => {
      const recorded: Record<string, number> = {}
      recordFrontierConvergence(rt, (name, n) => void (recorded[name] = n))
      return recorded
    },
  }
}

const CONVERGED = { 'frontier.sealed_still_open': 0 }

/** A report anybody may read, signed in or not: the host's own signed-out control refutes the crossing. */
async function servePublicReports() {
  const notes = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      if (req.method === 'POST') {
        const id = `rep_${randomUUID()}`
        notes.set(id, String((JSON.parse(raw) as { note: unknown }).note))
        return send(201, { id })
      }
      const id = req.url?.split('/')[3] ?? ''
      const note = notes.get(id)
      return note === undefined ? send(404, {}) : send(200, { id, note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async () => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

describe('one real verdict leaves less open work', { concurrency: true }, () => {
  it('policy_sealed closes the operation; the other persona stays a fact until it is judged too', async t => {
    const s = await scan(t, { guard: 'none' })
    assert.equal((await s.prove('mia')).reasonCode, 'effect_policy_open')
    assert.deepEqual(s.owed(), { personas: [], authz: false, unjudged: ['olga'] })
    assert.deepEqual(s.counters(), CONVERGED)
    assert.equal((await s.prove('olga')).reasonCode, 'effect_policy_open')
    assert.deepEqual(s.owed(), { personas: [], authz: false, unjudged: [] })
    assert.deepEqual(s.counters(), CONVERGED)
  })

  it('confirmed closes the operation; the other persona stays a fact', async t => {
    const s = await scan(t, { guard: 'raw_path' })
    const out = await s.prove('mia', crossScript(true))
    assert.equal(out.confirmed, true, out.reasonCode ?? '')
    assert.deepEqual(s.owed(ENCODED_REPORT), { personas: [], authz: false, unjudged: ['olga'] })
    assert.deepEqual(s.counters(), CONVERGED)
  })

  it('refuted closes the operation; the signed-out reader beside it stays a fact', async t => {
    const s = await scan(t, { guard: 'none', universe: 'live', serve: servePublicReports })
    assert.equal((await s.prove('mia')).reasonCode, 'public_route_or_anon_canary_leak')
    assert.deepEqual(s.owed(), { personas: [], authz: false, unjudged: ['anonymous', 'olga'] })
    await s.prove('olga')
    assert.deepEqual(s.owed(), { personas: [], authz: false, unjudged: ['anonymous'] })
    assert.deepEqual(s.counters(), CONVERGED)
  })
})
