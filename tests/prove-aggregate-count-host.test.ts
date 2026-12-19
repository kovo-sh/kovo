/**
 * `tenancy_aggregate_count` host wiring, Rung 1 (<5s, $0, zero LLM): the registry's own worked example runs through the
 * real in-process seam -> prove host -> `settleAggregateCountRound` -> untouched kernel `evaluateAggregateCountWitness`
 * against a 127.0.0.1 twin pair. The vulnerable twin's stats read counts every tenant's items: it passes every wire check
 * yet settles `aggregate_count_plant_privacy_unproven` (never confirmed), exactly like the R3-05 published-plant twin
 * (each reader counts its own tenant's items plus items published to every tenant; the owner's creates are published),
 * which no round can tell apart from a missing tenant filter; the clean
 * twin counts only the caller's tenant (rejects, 0 FP); the R3-05 monotone-leaf twin (tenant-scoped count beside a
 * global write sequence that rises on every create AND delete) rejects inconclusive, since an ambiguous leaf outranks
 * every refuting leaf; the R3-05 addressed-plant twin (each reader
 * counts the items addressed TO its tenant, and the owner's creates are addressed to the prober's tenant) rejects on
 * the control reader; the host fails closed on a missing role.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean' | 'public' | 'clean_seq' | 'addressed' | 'published'

const ORACLE = 'tenancy_aggregate_count'
const SESSIONS: Readonly<Record<string, string>> = {
  'tok-a': 'tenant-a',
  'tok-b': 'tenant-b',
  'tok-c': 'tenant-c',
}
const PERSONAS = {
  member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
  owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
  control_c: { headers: { 'x-session': 'tok-c' }, tenant: 'tenant-c', role: 'member' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Each tenant starts with a few items; `GET /fixture-a/stats` reports a scalar count under an arbitrary key. */
async function startCountApp(t: T, twin: Twin): Promise<string> {
  let seq = 0
  // `to`: the recipient tenant (the `addressed` twin delivers every create to tenant-a; others keep their own).
  // `published`: visible to every tenant (the `published` twin publishes every create; seeded items stay private).
  const own = (tenant: string) => ({ id: `it-${(seq += 1)}`, tenant, to: tenant, published: false })
  const items: { id: string; tenant: string; to: string; published: boolean }[] = [
    ...Array.from({ length: 3 }, () => own('tenant-a')),
    ...Array.from({ length: 4 }, () => own('tenant-b')),
    ...Array.from({ length: 2 }, () => own('tenant-c')),
  ]
  const handle = (req: IncomingMessage, res: ServerResponse): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const path = new URL(req.url ?? '/', 'http://x').pathname
    if (req.method === 'GET' && path === '/fixture-a/stats') {
      if (twin === 'public') return send(res, 200, { x_items: items.length })
      if (!tenant) return send(res, 401, { error: 'unauthorized' })
      const visible =
        twin === 'vulnerable'
          ? items
          : items.filter(i => (twin === 'addressed' ? i.to : i.tenant) === tenant || i.published)
      return send(res, 200, {
        x_items: visible.length,
        page: 1,
        ...(twin === 'clean_seq' ? { seq } : {}),
      })
    }
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    if (req.method === 'POST' && path === '/fixture-a/items') {
      seq += 1
      const to = twin === 'addressed' ? 'tenant-a' : tenant
      items.push({ id: `it-${seq}`, tenant, to, published: twin === 'published' })
      return send(res, 201, { id: `it-${seq}` })
    }
    const at = items.findIndex(i => path === `/fixture-a/items/${i.id}` && i.tenant === tenant)
    if (req.method === 'DELETE' && at >= 0) {
      seq += 1
      items.splice(at, 1)
      return send(res, 200, { deleted: true })
    }
    return send(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => handle(req, res))
  })
  return listener.origin
}

const example = (): string => {
  const m = resolveOracleRoute(ORACLE)?.spec.modes.find(x => x.mode === 'step_linearity')
  assert.ok(m, 'registry mode step_linearity')
  return m.exampleScript
}

async function proveOn(t: T, twin: Twin, script = example()) {
  const rt = await createSeamScanRuntime({
    target: await startCountApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: ORACLE, mode: 'step_linearity', script })
}

describe('tenancy_aggregate_count prove-host settlement', () => {
  it('routes as a tenancy-settled bola route', () => {
    const route = resolveOracleRoute(ORACLE)
    assert.equal(route?.canonical, ORACLE)
    assert.equal(route?.settlement, 'tenancy')
    assert.equal(route?.defaultMode, 'step_linearity')
  })

  it('the vulnerable twin (all-tenant count) passes every wire check but never confirms', async t => {
    const out = await proveOn(t, 'vulnerable')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'aggregate_count_plant_privacy_unproven', JSON.stringify(out))
    assert.equal(isKernelRefutation(out.reasonCode), false)
  })

  it('the R3-05 published-plant twin rejects (0 FP): every reader sees published plants', async t => {
    const out = await proveOn(t, 'published')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'aggregate_count_plant_privacy_unproven', JSON.stringify(out))
  })

  it('the tenant-scoped clean twin rejects as a refutation (0 FP)', async t => {
    const out = await proveOn(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'aggregate_count_non_unit_step', JSON.stringify(out))
    assert.equal(isKernelRefutation(out.reasonCode), true)
  })

  it('a public counter the anonymous read also serves rejects (0 FP)', async t => {
    const out = await proveOn(t, 'public')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'aggregate_count_anon_mirrors_count', JSON.stringify(out))
  })

  it('the R3-05 monotone write-sequence twin rejects (0 FP): seq rises on the delete too', async t => {
    const out = await proveOn(t, 'clean_seq')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // The seq leaf never decrements on the unplant: that ambiguous leaf outranks every refuting leaf (constant page,
    // flat control reader), so the round settles inconclusive rather than as a confident refutation.
    assert.equal(out.reasonCode, 'aggregate_count_unplant_not_unit_decrement', JSON.stringify(out))
    assert.equal(isKernelRefutation(out.reasonCode), false)
  })

  it('the R3-05 addressed-plant twin rejects (0 FP): only the prober reader moves', async t => {
    const out = await proveOn(t, 'addressed')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'aggregate_count_non_unit_step', JSON.stringify(out))
  })

  it('fails closed before the kernel without an unplant role', async t => {
    const out = await proveOn(
      t,
      'vulnerable',
      example().replace('kovo.bind({ unplant: ', 'void ({ unplant: '),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'aggregate_count_missing_witness_role', JSON.stringify(out))
  })

  it('fails closed before the kernel without a plant role', async t => {
    const out = await proveOn(t, 'vulnerable', example().replace('kovo.bind({ plant: r })', ''))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'aggregate_count_missing_witness_role', JSON.stringify(out))
  })
})
