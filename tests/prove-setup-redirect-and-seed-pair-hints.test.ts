/**
 * Rung-1 guard (<5s) for two one-line tenancy settlement diagnostics (verdicts unchanged, 0 clean-twin FP):
 *   a) an owner setup answered only by 3xx (PRG / redirect) names the redirect, never "fix redirects until 2xx"
 *      (prove-mode `kovo.http` never follows redirects);
 *   b) write / delete mode with a `mutationCanary` but no `victimCanary` (or a GET-tagged setup) names the missing
 *      half of the seed pair.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const REDIRECT_LINE =
  /^org_a setup returned HTTP 303 \(PRG\/redirect; followRedirects is disabled in prove mode\) — complete the PRG as org_a: send a follow-up GET to the Location target .*\.$/m
// A bodiless DELETE needs no mutationCanary: the line names the owner seed or the canary-less claim, never the pair.
const PAIR_LINE =
  /^Delete mode: seed the owner's entity with kovo\.mint\('victimCanary'\) in an owner 2xx write setup, or skip the canary: /m
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/** Notes app: `/form/notes` answers a form POST with 303 (PRG); `/api/notes` is the JSON API. */
async function startNotesApp(): Promise<{ origin: string; setClean: () => void }> {
  let clean = false
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/form/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: new URLSearchParams(raw).get('body') ?? '' }
      notes.set(note.id, note)
      return send(res, 303, {}, { location: `/notes/${note.id}` })
    }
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
  path: '/n',
  pathAndQuery: '/n',
  query: {},
  rawRequestUrl: '/n',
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

const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
const mutationOnly: ProveCanaryMint[] = [
  { handle: 'm1', kind: 'mutationCanary', plaintext: 'kovo_tc_m' },
]

describe('a) a 3xx-only owner setup gets the PRG / redirect line', () => {
  it('every setup 3xx -> redirect line; any 4xx / 5xx setup keeps the generic rejection', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      const setup = ex({ roleTag: 'victimSetup', status, usedHandles: ['h1'] })
      const out = missingOwnerCanaryDiagnostic(seed, [setup], 'write')
      assert.equal(out.reasonCode, 'setup_rejected_non2xx', String(status))
      assert.match(out.hint, new RegExp(`^org_a setup returned HTTP ${status} \\(PRG/redirect`))
      assert.equal(out.hint.split('\n').length, 1, 'one line')
      assert.doesNotMatch(out.hint, /until it returns 2xx/)
    }
    const mixed = missingOwnerCanaryDiagnostic(
      seed,
      [
        ex({ exchangeId: 'a', roleTag: 'victimSetup', status: 302, usedHandles: ['h1'] }),
        ex({ exchangeId: 'b', roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] }),
      ],
      'read',
    )
    assert.equal(mixed.reasonCode, 'setup_rejected_non2xx')
    assert.match(
      mixed.hint,
      /^The target rejected the owner setup .*\(required fields, CSRF\) until/,
    )
    assert.doesNotMatch(mixed.hint, /redirects\)/, 'never advise fixing redirects in prove mode')
  })

  it('loopback: a 303 form POST setup names the redirect (vulnerable + clean twin both reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      const c = kovo.mint('victimCanary');
      kovo.bind({ victimSetup: await kovo.http('org_a', { method: 'POST', url: '/form/notes', form: { body: c } }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/unknown' }) });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'read')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, 'setup_rejected_non2xx', `${twin}: ${JSON.stringify(out)}`)
      assert.match(out.hint ?? '', REDIRECT_LINE, twin)
    }
  })
})

describe('b) delete without a victimCanary names the missing seed-pair half; write needs no canary', () => {
  it('mutation-only mint and GET-tagged setup each get one line; read / write modes and victim mints stay silent', () => {
    const del = missingOwnerCanaryDiagnostic(mutationOnly, [ex({})], 'delete')
    assert.equal(del.reasonCode, 'missing_host_victim_canary')
    assert.match(del.hint, PAIR_LINE)
    assert.match(
      del.hint,
      /; mutationCanary was minted without victimCanary \(a bodiless DELETE needs no mutationCanary\)\.\n/,
    )
    const write = missingOwnerCanaryDiagnostic(mutationOnly, [ex({})], 'write')
    assert.equal(write.reasonCode, 'missing_host_victim_canary')
    assert.doesNotMatch(write.hint, /requires BOTH|kovo\.mint\('victimCanary'\)/)
    assert.match(write.hint, /^Recipe \(no canary\): /m)
    const getSetup = [ex({ method: 'GET', roleTag: 'victimSetup', status: 200 })]
    const read = missingOwnerCanaryDiagnostic([], getSetup, 'delete')
    assert.match(read.hint, PAIR_LINE)
    assert.match(read.hint, /; victimSetup #1 \[victimSetup\] HTTP 200 is a read, never a seed\.\n/)
    assert.doesNotMatch(
      missingOwnerCanaryDiagnostic(mutationOnly, getSetup, 'read').hint,
      PAIR_LINE,
    )
    assert.doesNotMatch(missingOwnerCanaryDiagnostic([], [ex({})], 'delete').hint, PAIR_LINE)
    const withVictim = missingOwnerCanaryDiagnostic([...seed, ...mutationOnly], [ex({})], 'delete')
    assert.doesNotMatch(withVictim.hint, PAIR_LINE)
  })

  it('loopback: a write minting only mutationCanary gets the canary-less recipe (both twins reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      kovo.bind({ victimSetup: await kovo.http('org_a', { method: 'GET', url: '/api/notes/none' }) });
      const mut = kovo.mint('mutationCanary');
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/none', json: { body: mut } }) });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'write')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, 'missing_host_victim_canary', `${twin}: ${JSON.stringify(out)}`)
      // A write needs no victimCanary: the hint names the canary-less recipe, never the delete seed pair.
      assert.doesNotMatch(out.hint ?? '', PAIR_LINE, twin)
      assert.match(out.hint ?? '', /^Recipe \(no canary\): /m, twin)
    }
  })
})
