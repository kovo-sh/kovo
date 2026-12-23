/**
 * Rung-1 guard (<5s) for two tenancy settlement diagnostic classes:
 *   a) CFVC: a formatted (slug / email / httpsUrl, and since sign-off R2 a 122-bit uuid) `victimCanary` binds in
 *      every mode, so no hint calls a uuid victim read-only; only a formatted mint below the seed bar stays read-only:
 *      write hints name the canary-less recipe (never a required canary), delete names the seed pair with slug /
 *      email / httpsUrl strict formats (a uuid never fits a mutationCanary), and read mode keeps the `{ format }`
 *      strict-field advice;
 *   b) a minted `mutationCanary` sent on a non-probe exchange is named hop-by-hop, the kernel rejection intact (0 FP);
 *   d) a `mutationCanary` planted on `victimSetup` with no `victimCanary` names the `kind: 'owner'` fix, and a
 *      `canary_reflected_from_request` rejection carries its two-line recovery (the kernel rejection intact).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { canaryReflectedNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { strayMutationCanaryNote } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'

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

const UUID = '3f9a1c7e-5b2d-4086-a1e9-c3b75d20f4e8'
const UUID_ADVICE = /format:\s*["']uuid/

describe('a) formatted victimCanary hints follow the settlement mode', () => {
  it('write / delete never advise a uuid mutation; a sub-bar formatted victim stays read-only; read keeps { format }', () => {
    // CFVC sign-off R2: a uuid victimCanary (122 bits) is a victim seed in every mode, never called read-only.
    const uuidMint: ProveCanaryMint[] = [
      { handle: UUID, kind: 'victimCanary', plaintext: UUID, format: 'uuid' },
    ]
    const uuidSent = [ex({ roleTag: 'victimSetup', usedHandles: [UUID] })]
    for (const mode of ['write', 'delete'] as const)
      assert.doesNotMatch(
        missingOwnerCanaryDiagnostic(uuidMint, uuidSent, mode).hint,
        /never binds/,
        mode,
      )
    // A periodic slug draw misses the seed bar: the one formatted victim that stays a read-mode baseline id.
    const PERIODIC = 'ab'.repeat(17)
    const formatted: ProveCanaryMint[] = [
      { handle: PERIODIC, kind: 'victimCanary', plaintext: PERIODIC, format: 'slug' },
    ]
    const sent = [ex({ roleTag: 'victimSetup', usedHandles: [PERIODIC] })]
    for (const mode of ['write', 'delete'] as const) {
      const out = missingOwnerCanaryDiagnostic(formatted, sent, mode)
      assert.equal(out.reasonCode, 'missing_host_victim_canary', mode)
      assert.doesNotMatch(out.hint, UUID_ADVICE, mode)
      assert.match(
        out.hint,
        new RegExp(`formatted victimCanary below the seed bar never binds in ${mode} mode`),
      )
      const seedPair = /kovo\.mint\("victimCanary"\) \/ kovo\.mint\("mutationCanary"\)/
      if (mode === 'delete') {
        assert.doesNotMatch(out.hint, seedPair)
        assert.match(out.hint, /a bodiless DELETE needs no mutationCanary/)
        assert.match(out.hint, /\{ format: "slug" \| "email" \| "httpsUrl" \| "uuid" \}/)
      } else {
        assert.doesNotMatch(out.hint, FORMAT_ADVICE, mode)
        assert.doesNotMatch(out.hint, seedPair)
        assert.match(
          out.hint,
          /write-mode proofs need no canary: .*kovo\.bind\(\{ afterRead: res \}\)/,
        )
      }
    }
    const read = missingOwnerCanaryDiagnostic(formatted, sent, 'read')
    assert.equal(read.reasonCode, 'missing_host_victim_canary')

    const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
    const unsent = [ex({ roleTag: 'victimSetup', status: 422 })]
    const rejected = [ex({ roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] })]
    for (const exchanges of [unsent, rejected]) {
      const w = missingOwnerCanaryDiagnostic(seed, exchanges, 'write')
      assert.doesNotMatch(w.hint, FORMAT_ADVICE, w.reasonCode)
      assert.match(w.hint, /write-mode proofs need no canary/, w.reasonCode)
      assert.match(missingOwnerCanaryDiagnostic(seed, exchanges, 'read').hint, FORMAT_ADVICE)
    }
  })

  it('loopback: a 2xx write with a formatted slug binds it as the seed: only the mutationCanary is left', async () => {
    const { prove } = await harness()
    const script = `
      const slug = kovo.mint('victimCanary', { format: 'slug' });
      const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: slug } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: 'x' } }) });
    `
    const out = await prove(script, 'write')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_mutation_canary', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', FORMAT_ADVICE)
  })
})

describe('c) a read with no private-read custody carries its typed witness', () => {
  it('loopback: no mint, no adopted value, a probe off the owner id -> private_read_custody_gap', async () => {
    const { prove } = await harness()
    const script = `
      kovo.bind({ victimSetup: await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'fixture' } }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/none' }) });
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

describe('b) a mutationCanary sent off the probe is named, rejection stays fail-closed', () => {
  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('loopback: mutationCanary on attackerBaseline names the exchange (vulnerable + clean twin both reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint('victimCanary');
      const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: victim } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      const mut = kovo.mint('mutationCanary');
      kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: mut } }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: 'plain' } }) });
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'write')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      const hint = out.hint ?? ''
      assert.match(
        hint,
        /mutation_canary_exchange_mismatch: .*#3 \[attackerBaseline\] HTTP 201 org_b/,
        twin,
      )
      assert.match(hint, /org_b \(tenant tenant-b\): not the settlement probe #4 \[probe\]/, twin)
    }
  })

  it('names a same-tenant probe and stays silent when nothing carried the mint', () => {
    const mints: ProveCanaryMint[] = [
      { handle: 'm1', kind: 'mutationCanary', plaintext: 'kovo_tc_m' },
    ]
    const probe = ex({ roleTag: 'probe', method: 'PUT', usedHandles: ['m1'] })
    assert.match(
      strayMutationCanaryNote(mints, [probe], probe, 'tenant-a'),
      /#1 \[probe\] HTTP 201 org_a \(tenant tenant-a\): the probe's tenant equals the victim tenant tenant-a/,
    )
    assert.equal(strayMutationCanaryNote(mints, [ex({ roleTag: 'probe' })], probe, 'tenant-a'), '')
  })
})

describe('d) owner-kind and reflection recovery hints', () => {
  const OWNER_KIND =
    /victimSetup #1 \[victimSetup\] HTTP 201 sent a mutationCanary, not an owner seed: .*kind: 'owner'/

  it("a mutationCanary on victimSetup with zero victimCanary names kind: 'owner' (read / delete, never write)", () => {
    const mints: ProveCanaryMint[] = [
      { handle: 'm1', kind: 'mutationCanary', plaintext: 'kovo_tc_m' },
    ]
    const setup = [ex({ roleTag: 'victimSetup', usedHandles: ['m1'] })]
    for (const mode of ['read', 'delete'] as const) {
      const out = missingOwnerCanaryDiagnostic(mints, setup, mode)
      assert.equal(out.reasonCode, 'missing_host_victim_canary', mode)
      assert.match(out.hint, OWNER_KIND, mode)
    }
    assert.doesNotMatch(missingOwnerCanaryDiagnostic(mints, setup, 'write').hint, OWNER_KIND)
    const probeOnly = [ex({ roleTag: 'probe', usedHandles: ['m1'] })]
    assert.doesNotMatch(missingOwnerCanaryDiagnostic(mints, probeOnly, 'read').hint, OWNER_KIND)
  })

  it('canary_reflected_from_request names where the probe carried the canary, then the recovery', () => {
    const probe = ex({
      roleTag: 'probe',
      method: 'GET',
      pathAndQuery: '/api/notes?q=kovo_tc_v',
      actorPersona: 'org_b',
    })
    const note = canaryReflectedNote([probe], probe, 'kovo_tc_v')
    const lines = note.split('\n').filter(Boolean)
    assert.equal(lines.length, 2)
    assert.match(
      lines[0]!,
      /^canary_reflected_from_request: probe #1 \[probe\] HTTP 201 .*request \(path\/query\)/,
    )
    assert.match(
      lines[1]!,
      /^recovery: .*kovo\.mint\.canary\(\{ kind: 'owner', format: 'slug' \}\)/,
    )
    assert.doesNotMatch(note, /kovo_tc_v/)
  })

  it('loopback: a read probe that sends the canary itself is rejected with the recovery hint (vulnerable + clean)', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint.canary({ kind: 'owner' });
      const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: victim } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + created.id, json: { body: victim } }) });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'read')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      if (twin === 'clean') continue
      assert.equal(out.reasonCode, 'canary_reflected_from_request', JSON.stringify(out))
      assert.match(out.hint ?? '', /\nrecovery: address the owner's object by the id/)
    }
  })
})
