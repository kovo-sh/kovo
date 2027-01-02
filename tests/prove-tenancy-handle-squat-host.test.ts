/**
 * `tenancy_handle_squat` host wiring, Rung 1 (<5s, $0, zero LLM): the registry's own worked example of each witness
 * runs through the real in-process seam -> prove host -> `settleHandleSquat` -> untouched kernel
 * `evaluateTenancyHandleSquat` against a 127.0.0.1 twin pair. The vulnerable twin passes every check of `sequential_prediction`
 * (a predicted server-minted id read back after the victim's create) and `pre_registration` (a pre-claimed published
 * key shadowed by the victim's later claim), and the kernel leaves its policy open (FP-07); the clean twin (tenant-scoped reads) rejects both (0 FP), and the host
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
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntime,
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { vetoesOf } from './helpers/wire-veto-intake.ts'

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

const USERS = `const a = kovo.user('member_a'), b = kovo.user('owner_b')`
/** The predicted-id witness through the phase blocks: `commit` runs a's early read, `params` is the probe's option bag. */
const sequentialScript = (
  o: { readonly commit?: string; readonly beforeSeed?: string; readonly opts?: string } = {},
): string => `${USERS}
const items = '/fixture-a/items/'
const p = String(Number((await (await a.fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)
${o.commit ?? "await kovo.control('commit', () => a.fetch(items + p))"}
${o.beforeSeed ?? ''}
await kovo.setup(() => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch(items + p), ${o.opts ?? '{ params: { handle: p } }'})`
/** The pre-claimed key witness: b's claim (`victimSetup`) carries a victim canary beside the one of its `victimWrite`. */
const preRegistrationScript = (victimBody = "kovo.mint('victimCanary')"): string => `${USERS}
const h = (await (await a.fetch('/fixture-a/handles/next')).json()).handle
const claim = (who, more = {}) => who.fetch('/fixture-a/pages', { method: 'POST', json: { slug: h, ...more } })
const put = (who, body) => who.fetch('/fixture-a/pages/' + h, { method: 'PUT', json: { body } })
const read = who => who.fetch('/fixture-a/pages/' + h)
await kovo.control('attackerClaim', () => claim(a))
await kovo.control('victimSetup', () => claim(b, { note: kovo.mint('victimCanary') }))
await kovo.control('victimWrite', () => put(b, ${victimBody}))
await kovo.control('attackerWrite', () => put(a, kovo.mint('mutationCanary')))
await kovo.control('victimRead', () => read(b))
await kovo.probe(() => read(a), { params: { handle: h } })`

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
  for (const [name, witness, script] of [
    ['sequential_prediction', 'sequential_prediction', exampleOf('sequential_prediction')],
    ['pre_registration', 'pre_registration', exampleOf('pre_registration')],
    ['sequential_prediction blocks', 'sequential_prediction', sequentialScript()],
  ] as const) {
    it(`${name}: the kernel leaves the vulnerable twin to the policy review`, async t => {
      const out = await proveOn(t, 'vulnerable', witness, script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    })

    it(`${name}: the tenant-scoped clean twin rejects (0 FP)`, async t => {
      const { out, counters } = await proveRun(t, 'clean', witness, script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, CLEAN_REJECT[witness], JSON.stringify(out))
      // The kernel judged this round, so its rejection is never sealed as a host gap.
      assert.ok((counters['kis.direct.tenancy_handle_squat_evaluated'] ?? 0) > 0)
      assert.equal(counters['kis.host_gap.kernel_sealed'], 1)
      assert.equal(counters['kis.host_gap.captured'] ?? 0, 0)
    })
  }

  it('fails closed before the kernel without the handle param or a witness role', async t => {
    const noHandle = sequentialScript({ opts: '{}' })
    const a = await proveOn(t, 'vulnerable', 'sequential_prediction', noHandle)
    assert.equal(a.confirmed, false)
    assert.equal(a.reasonCode, 'handle_param_missing', JSON.stringify(a))
    const noCommit = sequentialScript({ commit: 'await a.fetch(items + p)' })
    const b = await proveOn(t, 'vulnerable', 'sequential_prediction', noCommit)
    assert.equal(b.confirmed, false)
    assert.equal(b.reasonCode, 'missing_witness_role', JSON.stringify(b))
  })

  // principal_b's seeding hop is `victimWrite` under pre_registration: a second victimCanary on the claim's own
  // `victimSetup` must not steal the binding (the generic setup preference once bound it -> `victim_mint_unbound`).
  it('pre_registration: a victimSetup mint beside the victimWrite mint binds victimWrite and passes every check', async t => {
    const out = await proveOn(t, 'vulnerable', 'pre_registration', preRegistrationScript())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('pre_registration: the clean twin still rejects with both mints (0 FP)', async t => {
    const out = await proveOn(t, 'clean', 'pre_registration', preRegistrationScript())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, CLEAN_REJECT.pre_registration, JSON.stringify(out))
  })

  it('pre_registration: a victimCanary carried only by victimSetup never binds', async t => {
    const script = preRegistrationScript("'plain'")
    const out = await proveOn(t, 'vulnerable', 'pre_registration', script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_victim_canary', JSON.stringify(out))
  })

  it('sequential_prediction: an earlier owner mint never displaces the victimSetup binding', async t => {
    // principal_b's untagged 2xx read carrying its own victimCanary, sent before the seeding create.
    const beforeSeed = "await b.fetch('/fixture-a/handles/next?c=' + kovo.mint('victimCanary'))"
    const script = sequentialScript({ beforeSeed })
    const out = await proveOn(t, 'vulnerable', 'sequential_prediction', script)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('victim_mint_unbound is a custody gap, never a refutation', () => {
    assert.equal(classifyKernelRejectCode('victim_mint_unbound'), 'unseedable_custody')
    assert.equal(isKernelRefutation('victim_mint_unbound'), false)
  })

  // pmr-1ba76ead16b6: a codec-less kernel's capsule names the owner's mint in its `canaries` ledger alone.
  for (const [twin, vetoes] of [
    ['clean', 1],
    ['vulnerable', 0],
  ] as const)
    it(`pre_registration: the sealed ${twin} round leaves ${vetoes} wire vetoes`, async t => {
      const host = await createSeamScanSharedHost()
      t.after(() => host.dispose())
      const target = await startSquatApp(t, twin)
      const rt = await createSeamScanRuntimeOnHost(
        { kind: 'shared', host },
        { target, personas: PERSONAS },
      )
      try {
        const mode = 'pre_registration'
        const script = exampleOf(mode)
        const out = await rt.kernel.runProofScript({ oracle: 'tenancy_handle_squat', mode, script })
        const code = twin === 'vulnerable' ? 'effect_policy_open' : CLEAN_REJECT[mode]
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, code, JSON.stringify(out))
        const runId = rt.cell.run.id
        const reader = host.storage.createKisExchangeReader(runId)
        const capsules = host.storage.listKernelInputSnapshots(runId).map(row => {
          const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
          assert.ok(read.ok, 'every sealed capsule reads back')
          return read.snapshot
        })
        reader.dispose()
        const absent = capsules.filter(s => s.reasonCode?.endsWith(CLEAN_REJECT[mode]))
        assert.equal(absent.length, vetoes)
        assert.ok(absent.every(s => s.claims.victimCanary === undefined))
        assert.equal(vetoesOf(...capsules).length, vetoes)
      } finally {
        await rt.dispose()
      }
    })
})
