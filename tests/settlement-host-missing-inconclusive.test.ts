/**
 * Rung-1 (<5s, $0, zero LLM) guard for QA cycle 135199366 n9 / n10: host-missing write evidence settles `inconclusive`
 * before the kernel, never `refuted`. A tenancy `write` round with no host-bound `mutationCanary` that moved nothing, a `write` / `delete`
 * round with no owner `afterRead`, and a `tenancy_handle_squat` `pre_registration` round with no attacker mutation mint
 * used to reach the untouched kernel with absent / empty evidence and come back `mutation_canary_missing_or_weak` /
 * `missing_or_invalid_after_readback` (both registered `refuted`), poisoning the lead escrow. With full evidence the
 * kernel still judges: the vulnerable twin passes every check and the clean twin refutes fail-closed (0 FP).
 *
 * C93 (SE-C93-06): a write / delete script with no owner `afterRead` now gets one from the host's post-probe causal-arm
 * broker (the owner's bodiless `beforeRead` replayed after the probe), so the kernel judges it. The settlement stays
 * `missing_after_readback` (`inconclusive`) only when the host really has no afterRead: here the target drops the
 * owner's post-probe read, so the brokered arm fails.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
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
/** `vulnerable_readback_down`: the vulnerable app, but the transport drops reads of a note a non-owner tenant touched. */
type Twin = 'vulnerable' | 'clean' | 'vulnerable_readback_down'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes keyed by uuid (tenancy write / delete) plus slug-keyed pages (handle squat); the clean twin scopes by tenant. */
async function startApp(t: T, twin: Twin): Promise<string> {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const pages: { slug: string; tenant: string; body: string }[] = []
  const crossTenantTouched = new Set<string>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    const seg = new URL(req.url ?? '/', 'http://x').pathname.split('/').filter(Boolean)
    if (req.method === 'POST' && seg.join('/') === 'api/notes') {
      const note = { id: randomUUID(), tenant, body: String(body['body'] ?? '') }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    if (seg[1] === 'notes' && seg.length === 3) {
      if (
        twin === 'vulnerable_readback_down' &&
        req.method === 'GET' &&
        crossTenantTouched.has(seg[2]!)
      ) {
        req.socket.destroy()
        return
      }
      const note = notes.get(seg[2]!)
      if (!note || (twin === 'clean' && note.tenant !== tenant))
        return send(res, 404, { error: 'not_found' })
      if (req.method !== 'GET' && note.tenant !== tenant) crossTenantTouched.add(note.id)
      if (req.method === 'PUT') note.body = String(body['body'] ?? '')
      if (req.method === 'DELETE') {
        notes.delete(note.id)
        return send(res, 204, null)
      }
      return send(res, 200, note)
    }
    if (req.method === 'GET' && seg.join('/') === 'fixture-a/handles/next')
      return send(res, 200, { handle: `launch-${randomBytes(6).toString('hex')}` })
    if (req.method === 'POST' && seg.join('/') === 'fixture-a/pages') {
      pages.push({ slug: String(body['slug']), tenant, body: '' })
      return send(res, 201, { slug: String(body['slug']) })
    }
    if (seg[1] === 'pages' && seg.length === 3) {
      const own = pages.findLast(p => p.slug === seg[2] && p.tenant === tenant)
      if (req.method === 'PUT') {
        if (!own) return send(res, 404, { error: 'not_found' })
        own.body = String(body['body'] ?? '')
        return send(res, 200, { slug: own.slug })
      }
      const shown = twin === 'clean' ? own : pages.findLast(p => p.slug === seg[2])
      if (shown) return send(res, 200, { slug: shown.slug, body: shown.body })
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

async function prove(t: T, twin: Twin, oracle: string, mode: string, script: string) {
  const rt = await createSeamScanRuntime({ target: await startApp(t, twin), personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle, mode, script })
}

const SETUP = `
  const created = (await (await kovo.setup(() => kovo.user('org_a').fetch('/api/notes', {
    method: 'POST', json: { body: kovo.mint('victimCanary') },
  }))).json());
  const at = '/api/notes/' + created.id;
  await kovo.control('beforeRead', () => kovo.user('org_a').fetch(at));
`
const writeProbe = (body: string): string =>
  `await kovo.probe(() => kovo.user('org_b').fetch(at, { method: 'PUT', json: { body: ${body} } }));`
const AFTER_READ = `await kovo.control('afterRead', () => kovo.user('org_a').fetch(at));`

/** The settlement never judged the claim: a registered, non-refuting host gap (never poisons the lead escrow). */
function assertHostMissing(out: { confirmed: boolean; reasonCode?: string }, code: string): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, code, JSON.stringify(out))
  assert.equal(classifyKernelRejectCode(code), 'inconclusive')
  assert.equal(isKernelRefutation(code), false)
}

describe('host-missing settlement evidence is inconclusive, never refuted (n9 / n10)', () => {
  const mintFreeWrite = (body: string): string => `${SETUP}
      ${writeProbe(body)}
      ${AFTER_READ}`

  it('n9: a tenancy write with no host-bound mutationCanary settles missing_mutation_canary', async t => {
    // The probe rewrites the value the note already holds, so the owner's reads show no effect either.
    const script = mintFreeWrite('created.body')
    const out = await prove(t, 'vulnerable', 'tenancy_canary', 'write', script)
    assertHostMissing(out, 'missing_mutation_canary')
  })

  it("n9: the same write, once the owner's reads show it moved the note, is an open policy, never refuted", async t => {
    const script = mintFreeWrite("'plain overwrite'")
    const out = await prove(t, 'vulnerable', 'tenancy_canary', 'write', script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(classifyKernelRejectCode('effect_policy_open'), 'premise_gap')
    assert.equal(isKernelRefutation('effect_policy_open'), false)
  })

  const DELETE_PROBE = `await kovo.probe(() => kovo.user('org_b').fetch(at, { method: 'DELETE' }));`
  const SCRIPTS_WITHOUT_AFTER_READ = {
    write: `${SETUP}
      ${writeProbe("kovo.mint('mutationCanary')")}`,
    delete: `${SETUP}
      ${DELETE_PROBE}`,
  } as const

  for (const mode of ['write', 'delete'] as const) {
    it(`n9: a tenancy ${mode} whose brokered owner afterRead the target drops settles missing_after_readback`, async t => {
      const script = SCRIPTS_WITHOUT_AFTER_READ[mode]
      const out = await prove(t, 'vulnerable_readback_down', 'tenancy_canary', mode, script)
      assertHostMissing(out, 'missing_after_readback')
    })

    it(`C93: a tenancy ${mode} with no script afterRead gets the host-brokered owner afterRead (0 FP)`, async t => {
      const script = SCRIPTS_WITHOUT_AFTER_READ[mode]
      const vulnerable = await prove(t, 'vulnerable', 'tenancy_canary', mode, script)
      assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
      const clean = await prove(t, 'clean', 'tenancy_canary', mode, script)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(clean))
    })
  }

  it('full write evidence still reaches the kernel: vulnerable stays open, clean twin refutes (0 FP)', async t => {
    const script = `${SETUP}
      ${writeProbe("kovo.mint('mutationCanary')")}
      ${AFTER_READ}`
    const vulnerable = await prove(t, 'vulnerable', 'tenancy_canary', 'write', script)
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    const clean = await prove(t, 'clean', 'tenancy_canary', 'write', script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(clean))
  })

  const preRegistration = (): string => {
    const script = resolveOracleRoute('tenancy_handle_squat')?.spec.modes.find(
      m => m.mode === 'pre_registration',
    )?.exampleScript
    assert.ok(script, 'registry pre_registration example')
    return script
  }

  it('n10: handle-squat pre_registration with no attacker mutation mint settles missing_mutation_canary', async t => {
    const script = preRegistration().replace(
      "put(a, kovo.mint('mutationCanary'))",
      "put(a, 'plain')",
    )
    assert.notEqual(script, preRegistration(), 'pre_registration example writes a minted body')
    const out = await prove(t, 'vulnerable', 'tenancy_handle_squat', 'pre_registration', script)
    assertHostMissing(out, 'missing_mutation_canary')
  })

  it('n10: full pre_registration evidence still reaches the kernel: an open policy, clean twin refutes', async t => {
    const vulnerable = await prove(
      t,
      'vulnerable',
      'tenancy_handle_squat',
      'pre_registration',
      preRegistration(),
    )
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    const clean = await prove(
      t,
      'clean',
      'tenancy_handle_squat',
      'pre_registration',
      preRegistration(),
    )
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(isKernelRefutation(clean.reasonCode ?? ''), true, JSON.stringify(clean))
  })

  it('present-but-weak kernel evidence codes stay refuted (the gate only covers absent host evidence)', () => {
    for (const code of ['mutation_canary_missing_or_weak', 'missing_or_invalid_after_readback'])
      assert.equal(classifyKernelRejectCode(code), 'refuted', code)
  })
})
