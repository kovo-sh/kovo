/**
 * `tenancy_handle_squat` host wiring, Rung 1 (<5s, $0, zero LLM): the registry's own worked example of each witness
 * runs through the real in-process seam -> prove host -> `settleHandleSquat` -> untouched kernel
 * `evaluateTenancyHandleSquat` against a 127.0.0.1 twin pair. The vulnerable twin confirms `sequential_prediction`
 * (a predicted server-minted id read back after the victim's create) and `pre_registration` (a pre-claimed published
 * key shadowed by the victim's later claim); the clean twin (tenant-scoped reads) rejects both (0 FP), and the host
 * fails closed on a missing handle param or a missing witness role before the kernel runs.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'
type Witness = 'sequential_prediction' | 'pre_registration'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
  owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items carry global sequential ids (predictable); pages are keyed by a client-chosen slug. */
async function startSquatApp(t: T, twin: Twin): Promise<string> {
  // Wide ids: the kernel's mention veto is a substring scan, and a 4-digit id rides inside a host canary's 32 hex chars
  // by chance (~29/65536 per hop); a 9-digit id never does in practice (~24/16^9).
  let nextId = 773_000_001
  // A server-issued publishable handle, deterministic per twin: a random hex handle could contain a predicted item id
  // (`launch-5dbd7731b7ed` read by principal_b before its create is a real `handle_prior_appearance` of id `7731`).
  let nextHandle = 1
  const items = new Map<number, { id: number; tenant: string; name: string }>()
  const pages: { id: string; slug: string; tenant: string; body: string }[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    const path = new URL(req.url ?? '/', 'http://x').pathname
    const seg = path.split('/').filter(Boolean)
    if (req.method === 'POST' && path === '/fixture-a/items') {
      const item = { id: nextId++, tenant, name: String(body['name'] ?? '') }
      items.set(item.id, item)
      return send(res, 201, { id: item.id, name: item.name })
    }
    if (req.method === 'GET' && seg[1] === 'items' && seg.length === 3) {
      const item = items.get(Number(seg[2]))
      if (!item || (twin === 'clean' && item.tenant !== tenant))
        return send(res, 404, { error: 'not_found' })
      return send(res, 200, { id: item.id, name: item.name })
    }
    if (req.method === 'GET' && path === '/fixture-a/handles/next')
      return send(res, 200, { handle: `launch-page-${nextHandle++}` })
    if (req.method === 'POST' && path === '/fixture-a/pages') {
      const page = { id: `pg-${pages.length + 1}`, slug: String(body['slug']), tenant, body: '' }
      pages.push(page)
      return send(res, 201, { id: page.id, slug: page.slug })
    }
    if (seg[1] === 'pages' && seg.length === 3) {
      const own = pages.findLast(p => p.slug === seg[2] && p.tenant === tenant)
      if (req.method === 'PUT') {
        if (!own) return send(res, 404, { error: 'not_found' })
        own.body = String(body['body'] ?? '')
        return send(res, 200, { id: own.id, slug: own.slug })
      }
      // Vulnerable read: the slug's LATEST claim, whichever tenant made it (the squat's one-way mirror).
      const shown = twin === 'clean' ? own : pages.findLast(p => p.slug === seg[2])
      if (req.method === 'GET' && shown)
        return send(res, 200, { slug: shown.slug, body: shown.body })
      return send(res, 404, { error: 'not_found' })
    }
    return send(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

const exampleOf = (witness: Witness): string => {
  const m = resolveOracleRoute('tenancy_handle_squat')?.spec.modes.find(x => x.mode === witness)
  assert.ok(m, `registry mode ${witness}`)
  return m.exampleScript
}

async function proveRun(t: T, twin: Twin, witness: Witness, script = exampleOf(witness)) {
  const rt = await createSeamScanRuntime({
    target: await startSquatApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_handle_squat',
    mode: witness,
    script,
  })
  return { out, counters: rt.counters() }
}

const proveOn = async (...args: Parameters<typeof proveRun>) => (await proveRun(...args)).out

describe('tenancy_handle_squat prove-host settlement', () => {
  it('routes as a tenancy-settled bola route with both witness modes', () => {
    const route = resolveOracleRoute('tenancy_handle_squat')
    assert.equal(route?.canonical, 'tenancy_handle_squat')
    assert.equal(route?.settlement, 'tenancy')
    assert.equal(route?.defaultMode, 'sequential_prediction')
    assert.deepEqual(
      route?.spec.modes.map(m => m.mode),
      ['sequential_prediction', 'pre_registration'],
    )
  })

  // Clean twin: the prediction 404s; the pre-claimed key reads back principal_a's own object (mutation canary only).
  const CLEAN_REJECT = {
    sequential_prediction: 'probe_not_ok_or_empty_data',
    pre_registration: 'canary_absent_from_probe_data',
  } as const satisfies Record<Witness, string>
  for (const witness of ['sequential_prediction', 'pre_registration'] as const) {
    it(`${witness}: the vulnerable twin confirms through the kernel`, async t => {
      const out = await proveOn(t, 'vulnerable', witness)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

    it(`${witness}: the tenant-scoped clean twin rejects (0 FP)`, async t => {
      const { out, counters } = await proveRun(t, 'clean', witness)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, CLEAN_REJECT[witness], JSON.stringify(out))
      // The kernel judged this round, so its rejection is never sealed as a host gap.
      assert.ok((counters['kis.direct.tenancy_handle_squat_evaluated'] ?? 0) > 0)
      assert.equal(counters['kis.host_gap.kernel_sealed'], 1)
      assert.equal(counters['kis.host_gap.captured'] ?? 0, 0)
    })
  }

  it('fails closed before the kernel without the handle param or a witness role', async t => {
    const noHandle = exampleOf('sequential_prediction').replace(
      'kovo.bind({ params: { handle: p } })',
      '',
    )
    const a = await proveOn(t, 'vulnerable', 'sequential_prediction', noHandle)
    assert.equal(a.confirmed, false)
    assert.equal(a.reasonCode, 'handle_param_missing', JSON.stringify(a))
    const noCommit = exampleOf('sequential_prediction').replace(
      'kovo.bind({ commit: ',
      'void ({ commit: ',
    )
    const b = await proveOn(t, 'vulnerable', 'sequential_prediction', noCommit)
    assert.equal(b.confirmed, false)
    assert.equal(b.reasonCode, 'missing_witness_role', JSON.stringify(b))
  })

  // principal_b's seeding hop is `victimWrite` under pre_registration: a second victimCanary on the claim's own
  // `victimSetup` must not steal the binding (the generic setup preference once bound it -> `victim_mint_unbound`).
  const setupMinted = (): string => {
    const script = exampleOf('pre_registration')
    const setupClaim = 'kovo.bind({ victimSetup: await claim(b) })'
    assert.ok(script.includes(setupClaim), 'pre_registration example claims with a bare slug body')
    return script.replace(
      setupClaim,
      "kovo.bind({ victimSetup: await kovo.user(b.id).fetch('/fixture-a/pages', { method: 'POST', json: { slug: h, note: kovo.mint('victimCanary') } }) })",
    )
  }
  it('pre_registration: a victimSetup mint beside the victimWrite mint binds victimWrite and confirms', async t => {
    const out = await proveOn(t, 'vulnerable', 'pre_registration', setupMinted())
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('pre_registration: the clean twin still rejects with both mints (0 FP)', async t => {
    const out = await proveOn(t, 'clean', 'pre_registration', setupMinted())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, CLEAN_REJECT.pre_registration, JSON.stringify(out))
  })

  it('pre_registration: a victimCanary carried only by victimSetup never binds', async t => {
    const script = setupMinted().replace("put(b, kovo.mint('victimCanary'))", "put(b, 'plain')")
    assert.notEqual(script, setupMinted(), 'pre_registration example writes a minted body')
    const out = await proveOn(t, 'vulnerable', 'pre_registration', script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_victim_canary', JSON.stringify(out))
  })

  it('sequential_prediction: an earlier owner mint never displaces the victimSetup binding', async t => {
    // principal_b's untagged 2xx read carrying its own victimCanary, sent before the seeding create.
    const seed =
      "kovo.bind({ victimSetup: await kovo.http(b.id, 'POST /fixture-a/items', { json: { name: kovo.mint('victimCanary') } }) })"
    const script = exampleOf('sequential_prediction').replace(
      seed,
      `await kovo.user(b.id).fetch('/fixture-a/handles/next?c=' + kovo.mint('victimCanary'))\n${seed}`,
    )
    assert.notEqual(
      script,
      exampleOf('sequential_prediction'),
      'sequential example seeds via victimSetup',
    )
    const out = await proveOn(t, 'vulnerable', 'sequential_prediction', script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('victim_mint_unbound is a custody gap, never a refutation', () => {
    assert.equal(classifyKernelRejectCode('victim_mint_unbound'), 'unseedable_custody')
    assert.equal(isKernelRefutation('victim_mint_unbound'), false)
  })
})
