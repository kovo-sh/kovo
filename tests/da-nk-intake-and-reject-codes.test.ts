/**
 * Rung-1: what may settle a claim nobody argued yet. A selector wire veto reaches only the actors it judged, a live
 * effect drops no board post before its review settles, a proof-setup reject code refutes no sibling attempt, and a
 * retest is `fixed` only on a probe the target answered with an access decision. Every arm has its clean twin.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { NO_ROLE_DENIAL_WITNESSES } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { boardOf, post, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const SETUP_CODES = [
  'after_readback_precedes_probe',
  'before_readback_not_before_probe',
  'before_readback_not_ok',
  'mint_not_successful',
  'probe_not_2xx',
  'probe_not_ok_or_empty_data',
  'probe_precedes_victim_anchor',
  'seed_not_2xx',
  'tenant_context_baseline_not_ok',
  'order_violation',
  'probe_not_ok',
  'valid_control_failed',
  'page_gate_owner_not_ok',
  'control_not_ok',
] as const

const DOC = '/api/docs/1'
const ROUTE = 'GET /api/docs/:id'
const vetoOf = (oracle: string) => vetoesOf({ ...publicObject(DOC), oracle })
const boardWith = (vetoedAs: string, oracle: string | null) =>
  boardOf({ wireVetoes: vetoOf(vetoedAs), boardLeads: [{ ...post(ROUTE, DOC), oracle }] })
const CLAIM = ['No role check (post-1).']
/** The defect review of a post naming no known class is never settled by a fact about who was served. */
const DEFECT_ARM = (oracle: string | null) =>
  oracle === 'bola' || oracle === 'intra_tenant_rbac' ? [] : [CLAIM]

test('a narrow cross-tenant wire veto leaves a post naming no actors, or other actors, open', () => {
  assert.equal(vetoOf('cross_tenant_read').length, 1)
  for (const oracle of [null, 'unspecified', 'authz', 'intra_tenant_rbac'])
    assert.deepEqual(
      boardWith('cross_tenant_read', oracle),
      [CLAIM, ...DEFECT_ARM(oracle)],
      String(oracle),
    )
})

test('clean twin: the veto still drops the question it judged, and an unscoped one every actor pairing', () => {
  for (const oracle of ['cross_tenant_read', 'bola'])
    assert.deepEqual(boardWith('cross_tenant_read', oracle), ['refuted_on_wire'], oracle)
  for (const oracle of [null, 'bola', 'intra_tenant_rbac'])
    assert.deepEqual(
      boardWith('authz', oracle),
      ['refuted_on_wire', ...DEFECT_ARM(oracle)],
      String(oracle),
    )
})

test('clean twin: a lead refused as a public object still drops a post naming no actors', () => {
  const boardLeads = [{ ...post(ROUTE, DOC), oracle: null }]
  assert.deepEqual(boardOf({ boardLeads }, [publicObject(DOC)]), ['refuted_on_wire', CLAIM])
})

/** SYNTHETIC: a member's served read whose only reject is the missing role premise (admissible). */
function servedRead(reasonCode: string): KernelInputSnapshotV1 {
  const round = publicObject(DOC)
  return {
    ...round,
    reasonCode,
    facts: round.facts.filter(f => f.isAnonymous !== true),
    claims: { ...round.claims, transcript: ['p'] },
  }
}
const leadsBeside = (reasonCode: string): readonly StoredVerificationLead['operationKey'][] =>
  selectWireLeads({
    rows: [servedRead('missing_role_restriction_premise'), servedRead(reasonCode)].map(
      (snapshot, i) => ({ id: `kis-${i}`, snapshot }),
    ),
    confirmed: [],
  }).leads.map(l => l.operationKey)

test('a proof-setup code refutes no sibling attempt, and is itself never a lead', () => {
  for (const code of SETUP_CODES) {
    assert.ok(isClassifiedRejectCode(code), code)
    assert.equal(isKernelRefutation(code), false, code)
    assert.ok(isHardDropRejectClass(classifyKernelRejectCode(code)), code)
    assert.deepEqual(leadsBeside(code), [ROUTE], code)
    const alone = { rows: [{ id: 'kis-0', snapshot: servedRead(code) }], confirmed: [] }
    assert.deepEqual(selectWireLeads(alone).leads, [], code)
  }
})

test('clean twin: a genuine refutation of the same object still holds the lead back', () => {
  for (const code of [
    'public_resource',
    'shared_tenant_resource',
    'canary_absent_from_probe_data',
  ]) {
    assert.equal(isKernelRefutation(code), true, code)
    assert.deepEqual(leadsBeside(code), [], code)
  }
})

const SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const res = await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary } });
  kovo.bind({ victimSetup: res });
  const created = await res.json();
  await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: 'draft' } });
  await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id });
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id }) });
`

/** A two-tenant notes API that refuses another tenant's read, and whose answer to a signed-out one is `state.foreignRead`. */
async function notesTarget(t: TestContext) {
  const state = { foreignRead: 200 }
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const server = createServer(async (req, res) => {
    const answer = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const tenant = req.headers['x-session']
    if (typeof tenant !== 'string' && req.method !== 'GET')
      return answer(401, { error: 'unauthorized' })
    if (typeof tenant === 'string' && req.method === 'POST') {
      const id = crypto.randomUUID()
      const note = { id, tenant, body: String(JSON.parse(body).body) }
      notes.set(id, note)
      return answer(201, note)
    }
    const note = notes.get((req.url ?? '').split('/').at(-1) ?? '')
    if (note === undefined) return answer(404, { error: 'not_found' })
    if (tenant !== undefined && note.tenant !== tenant) return answer(403, { error: 'refused' })
    if (tenant === undefined && state.foreignRead !== 200)
      return answer(state.foreignRead, { error: 'refused' })
    return answer(200, note)
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(async () => {
    const closed = new Promise<void>(done => server.close(() => done()))
    server.closeAllConnections()
    await closed
  })
  const address = server.address()
  assert.ok(address !== null && typeof address === 'object')
  return { origin: `http://127.0.0.1:${address.port}`, state }
}

test('retest: a denied probe is `fixed`; one the target never decided (a 5xx, a 429) is inconclusive', async t => {
  const target = await notesTarget(t)
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  const personas = rt.personas.map(p => ({ ...p, routingHeaders: {} }))
  const artifact = buildPersistedProveArtifact({
    proof: { oracle: 'tenancy_canary', mode: 'read', script: SCRIPT, hypothesis: 'idor' },
    targetOrigin: target.origin,
    personas,
    createdAt: 1,
  })
  const retest = async (foreignRead: number) => {
    target.state.foreignRead = foreignRead
    const { verdict, reasonCode, settled } = await retestProveScript(artifact, {
      ...proveHostTestPorts(),
      getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
      runId: `run-retest-${foreignRead}`,
      send: rt.broker.send,
      personas,
      positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' },
    })
    return { verdict, reasonCode, access: settled?.decisive?.probe?.accessDecision }
  }
  assert.equal((await retest(200)).verdict, 'reproduced')
  for (const denied of [403, 404])
    assert.deepEqual(await retest(denied), {
      verdict: 'fixed',
      reasonCode: 'kernel_refuted:probe_not_ok_or_empty_data',
      access: 'observed',
    })
  const broken = await retest(500)
  assert.deepEqual(broken, {
    verdict: 'inconclusive',
    reasonCode: 'retest_probe_access_unobserved',
    access: 'unobserved',
  })
  assert.equal((await retest(429)).verdict, 'inconclusive')
})
