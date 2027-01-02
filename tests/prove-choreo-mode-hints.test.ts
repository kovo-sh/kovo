/**
 * Rung-1 guard (<5s) for tenancy settlement rejections that carry raw facts, never host advice:
 *   a) CFVC: a formatted (slug / email / httpsUrl, and since sign-off R2 a 122-bit uuid) `victimCanary` binds in
 *      every mode, and a no-anchor hint is exactly its reason code plus the recorded steps;
 *   b) a minted `mutationCanary` sent on a non-probe exchange stays a fail-closed host gap (0 FP);
 *   c) a read with no private-read custody carries its typed witness;
 *   d) a read probe that sends the canary itself keeps the kernel's `canary_reflected_from_request` rejection.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { shapeCanaryFormat } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { NON_AUTHZ_PIVOT } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  missingOwnerCanaryDiagnostic,
  unanchoredSeedHintOf,
} from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

/** The guidance both unplanted-seed codes append after their code (and steps). */
const READ_ONLY_PIVOT =
  'For read-only seeded resources with no create/write endpoint to plant a host canary, prove via ' +
  '--oracle intra_tenant_rbac (owner read + sibling denial contrast) so it hands off to Tier-2'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const FORMAT_ADVICE = /format:\s*["'](slug|email|uuid)/
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes API: `vulnerable` lets any tenant read / update any note; `clean` enforces ownership. */
async function startNotesApp(): Promise<{ origin: string; setClean: () => void }> {
  let clean = false
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT') notes.set(note.id, { ...note, body })
    return send(res, 200, notes.get(note.id))
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin: `http://127.0.0.1:${addr.port}`, setClean: () => (clean = true) }
}

async function harness() {
  const app = await startNotesApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' | 'delete') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, prove }
}

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: over.exchangeId ?? 'x',
  seq: 1,
  origin: 'http://o',
  method: 'POST',
  path: '/api/notes',
  pathAndQuery: '/api/notes',
  query: {},
  rawRequestUrl: '/api/notes',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 201,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

describe('a) no-anchor hints are the reason code plus recorded steps', () => {
  it('every canary format gives the same bare code; rejected setups name their step', () => {
    // CFVC sign-off R2: every formatted victimCanary (a 122-bit uuid included) is a victim seed in every mode.
    const HEX = '3f9a1c7e5b2d4086a1e9c3b75d20f4e81c'
    for (const format of ['slug', 'email', 'httpsUrl', 'uuid'] as const) {
      const handle = shapeCanaryFormat(format, HEX)
      const mint: ProveCanaryMint[] = [{ handle, kind: 'victimCanary', plaintext: handle, format }]
      const sent = [ex({ roleTag: 'victimSetup', usedHandles: [handle] })]
      assert.deepEqual(missingOwnerCanaryDiagnostic(mint, sent, 'read'), {
        reasonCode: 'missing_host_victim_canary',
        hint: `missing_host_victim_canary: ${unanchoredSeedHintOf(sent, sent)}\n${NON_AUTHZ_PIVOT}`,
      })
    }
    const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
    const setup = { roleTag: 'victimSetup', status: 422 }
    assert.deepEqual(missingOwnerCanaryDiagnostic(seed, [ex(setup)], 'read'), {
      reasonCode: 'victim_canary_handle_not_transmitted',
      hint: `victim_canary_handle_not_transmitted: ${READ_ONLY_PIVOT}`,
    })
    assert.deepEqual(
      missingOwnerCanaryDiagnostic(seed, [ex({ ...setup, usedHandles: ['h1'] })], 'read'),
      {
        reasonCode: 'setup_rejected_non2xx',
        hint: 'setup_rejected_non2xx: #1 [victimSetup] HTTP 422',
      },
    )
  })

  it('loopback: a 2xx write with a formatted slug binds it as the seed: the moved field leaves the policy open', async () => {
    const { prove } = await harness()
    const script = `
      const slug = kovo.mint('victimCanary', { format: 'slug' });
      const created = (await kovo.setup(async () => (await kovo.user('org_a').fetch('/api/notes', {
        method: 'POST',
        json: { body: slug },
      })).json()));
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/' + created.id, { method: 'PUT', json: { body: 'x' } }));
    `
    const out = await prove(script, 'write')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', FORMAT_ADVICE)
  })
})

describe('c) a read with no private-read custody carries its typed witness', () => {
  it('loopback: no mint, no adopted value, a probe off the owner id -> private_read_custody_gap', async () => {
    const { prove } = await harness()
    const script = `
      await kovo.setup(() => kovo.user('org_a').fetch('/api/notes', { method: 'POST', json: { body: 'fixture' } }));
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/none'));
    `
    const out = await prove(script, 'read')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.deepEqual(out.rejectionFacts?.witness, {
      kind: 'typed_fact',
      fact: {
        kind: 'private_read_custody_gap',
        ownerResponseSteps: [1],
        probeStep: 2,
        adoptedValues: 0,
      },
      citation: null,
    })
  })
})

describe('b) a mutationCanary sent off the probe stays fail-closed', () => {
  it('loopback: mutationCanary on attackerBaseline never binds the probe (vulnerable + clean twin both reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint('victimCanary');
      const created = (await kovo.setup(async () => (await kovo.user('org_a').fetch('/api/notes', {
        method: 'POST',
        json: { body: victim },
      })).json()));
      await kovo.user('org_a').fetch('/api/notes/' + created.id);
      const mut = kovo.mint('mutationCanary');
      await kovo.control('attackerBaseline', () => kovo.user('org_b').fetch('/api/notes', { method: 'POST', json: { body: mut } }));
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/' + created.id, { method: 'PUT', json: { body: 'plain' } }));
      await kovo.user('org_a').fetch('/api/notes/' + created.id);
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'write')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      // The owner's reads show the vulnerable write moved the body; the clean twin refuses the probe, and says so.
      const expected = twin === 'clean' ? 'probe_not_ok_or_empty_data' : 'effect_policy_open'
      assert.equal(out.reasonCode, expected, `${twin}: ${JSON.stringify(out)}`)
      assert.doesNotMatch(out.hint ?? '', /mutation_canary_exchange_mismatch/, twin)
    }
  })
})

describe('d) a reflected canary is rejected by the kernel', () => {
  it('loopback: a read probe that sends the canary itself is rejected (vulnerable + clean)', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint('victimCanary');
      const created = (await kovo.setup(async () => (await kovo.user('org_a').fetch('/api/notes', {
        method: 'POST',
        json: { body: victim },
      })).json()));
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/' + created.id, { method: 'PUT', json: { body: victim } }));
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'read')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      if (twin === 'clean') continue
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
      assert.doesNotMatch(out.hint ?? '', /recovery:/)
    }
  })
})
