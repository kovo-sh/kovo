/**
 * Rung-1 guard (<5s, `$0`, loopback) for PRG owner setups in tenancy choreography: a `POST -> 302 / 303` create binds
 * the seed `victimCanary` ONLY when a later owner readback proves the created canary exists; the untouched tenancy
 * kernel judges every verdict. Fail-closed (0 FP) cases: a login-redirect 302, a failed-create 302 that replays the
 * submitted input from one-shot session flash or reflects it from the Location query, a canary another persona sent
 * first, and the clean twin whose cross-tenant write stays isolated.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { bindOwnerCanary } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

function send(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

function html(res: ServerResponse, text: string): void {
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(`<html><body>${text}</body></html>`)
}

/**
 * Server-rendered notes app. `POST /form/notes` creates and redirects (`?status=302|303`), or redirects back to the
 * form with the submitted body flashed for exactly one request when `title` is missing; `POST /form/expired` always
 * redirects to `/login`; `POST /form/echo` fails and reflects the body in the Location query. `vulnerable` lets any
 * tenant update any note by id; `clean` enforces ownership.
 */
async function startNotesApp(t: T, twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const flash = new Map<string, string>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers['x-session'] ?? '')
    const tenant = SESSIONS[session]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const flashed = flash.get(session)
    flash.delete(session)
    const form = new URLSearchParams(raw)
    if (req.method === 'POST' && url.pathname === '/form/notes') {
      if (!form.get('title')) {
        flash.set(session, form.get('body') ?? '')
        return send(res, 302, {}, { location: '/form/new' })
      }
      const note = { id: randomUUID(), tenant, body: form.get('body') ?? '' }
      notes.set(note.id, note)
      const status = url.searchParams.get('status') === '302' ? 302 : 303
      return send(res, status, {}, { location: `/notes/${note.id}` })
    }
    if (req.method === 'POST' && url.pathname === '/form/expired')
      return send(res, 302, {}, { location: '/login' })
    if (req.method === 'POST' && url.pathname === '/form/echo') {
      const location = `/form/new?body=${encodeURIComponent(form.get('body') ?? '')}`
      return send(res, 302, {}, { location })
    }
    if (url.pathname === '/login') return html(res, '<form>sign in</form>')
    if (url.pathname === '/form/new') {
      const value = flashed ?? url.searchParams.get('body') ?? ''
      return html(res, `<input name="body" value="${value}">`)
    }
    if (url.pathname === '/api/notes')
      return send(res, 200, { notes: [...notes.values()].filter(n => n.tenant === tenant) })
    const page = /^\/notes\/([^/]+)$/.exec(url.pathname)?.[1]
    if (page) return html(res, notes.get(page)?.body ?? 'gone')
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (twin === 'clean' && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT')
      notes.set(note.id, { ...note, body: String((JSON.parse(raw) as { body: unknown }).body) })
    return send(res, 200, notes.get(note.id))
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

async function prove(t: T, twin: 'vulnerable' | 'clean', mode: 'read' | 'write', script: string) {
  const rt = await createSeamScanRuntime({
    target: await startNotesApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
}

/** Owner PRG create, the redirected page, the owner JSON readback, then a cross-tenant write probe. */
const prgWriteScript = (status: 302 | 303) => `
  const v = kovo.mint('victimCanary');
  const created = await kovo.http('org_a', { method: 'POST', url: '/form/notes?status=${status}',
    form: { title: 't', body: v } }); kovo.bind({ victimSetup: created });
  const location = created.headers['location'];
  const id = location.split('/').pop();
  await kovo.http('org_a', { method: 'GET', url: location });
  kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + id }) });
  const m = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/' + id, json: { body: m } }) });
  kovo.bind({ afterRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + id }) });
`

/** A setup that never created anything, followed by owner reads and a cross-tenant write probe on a guessed id. */
const failedSetupScript = (setup: string, reads: string) => `
  const v = kovo.mint('victimCanary');
  const created = await kovo.http('org_a', ${setup});
  kovo.bind({ victimSetup: created });
  ${reads}
  kovo.bind({ beforeRead: await kovo.http('org_a', { method: 'GET', url: '/api/notes' }) });
  const m = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'PUT', url: '/api/notes/missing', json: { body: m } }) });
`

describe('PRG create + owner readback binds the seed (kernel judges)', () => {
  for (const status of [302, 303] as const) {
    it(`write ${status}: vulnerable twin confirms, clean twin rejects (0 FP)`, async t => {
      const vuln = await prove(t, 'vulnerable', 'write', prgWriteScript(status))
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      const clean = await prove(t, 'clean', 'write', prgWriteScript(status))
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      assert.notEqual(clean.reasonCode, 'setup_rejected_non2xx', JSON.stringify(clean))
    })
  }
})

describe('fail closed: a 302 with no readback proving the created canary never binds', () => {
  // The reflected Location carries the mint handle, so following it is a 2xx owner send of the seed (the pre-existing
  // 2xx binding): the kernel then rejects that echo anchor, still never the PRG binding.
  const cases: readonly (readonly [string, string, string, string])[] = [
    [
      'login redirect',
      `{ method: 'POST', url: '/form/expired', form: { title: 't', body: v } }`,
      `await kovo.http('org_a', { method: 'GET', url: created.headers['location'] });`,
      'setup_rejected_non2xx',
    ],
    [
      'failed create, flashed input read once',
      `{ method: 'POST', url: '/form/notes', form: { body: v } }`,
      `await kovo.http('org_a', { method: 'GET', url: created.headers['location'] });
       await kovo.http('org_a', { method: 'GET', url: '/form/new' });`,
      'setup_rejected_non2xx',
    ],
    [
      'failed create, Location reflects the input',
      `{ method: 'POST', url: '/form/echo', form: { title: 't', body: v } }`,
      `await kovo.http('org_a', { method: 'GET', url: '/api/notes' });
       await kovo.http('org_a', { method: 'GET', url: created.headers['location'] });`,
      'victim_anchor_unverified',
    ],
  ]
  for (const [name, setup, reads, code] of cases) {
    it(`${name}: vulnerable + clean twin reject ${code}`, async t => {
      for (const twin of ['vulnerable', 'clean'] as const) {
        const out = await prove(t, twin, 'write', failedSetupScript(setup, reads))
        assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
        assert.equal(out.reasonCode, code, `${twin}: ${JSON.stringify(out)}`)
        if (code !== 'victim_anchor_unverified') continue
        // The inline anchor facts ride the rejection hint: step + status, actor, canary sent / echoed.
        const hint = out.hint ?? ''
        assert.match(
          hint,
          /\nvictim_anchor_unverified_facts: anchor=#\d+ \[[\w-]+\] HTTP \d+ org_a \(tenant /,
        )
        assert.match(
          hint,
          /_facts: anchor=[^\n]* sentCanary=(?:true|false) echoedCanary=(?:true|false) /,
        )
      }
    })
  }
})

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: over.exchangeId ?? 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/n',
  pathAndQuery: '/n',
  query: {},
  rawRequestUrl: '/n',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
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

const CANARY = 'kovo_tc_00112233445566778899aabbccddeeff'
const seed = (): ProveCanaryMint[] => [{ handle: 'h1', kind: 'victimCanary', plaintext: CANARY }]
const setup = ex({
  exchangeId: 's',
  seq: 1,
  method: 'POST',
  status: 303,
  responseHeaders: { location: '/n/1' },
  usedHandles: ['h1'],
})
const page = ex({ exchangeId: 'p', seq: 2, responseBody: `<p>${CANARY}</p>` })
const read = ex({ exchangeId: 'r', seq: 3, responseBody: `{"body":"${CANARY}"}` })

describe('bindOwnerCanary PRG binding selector', () => {
  it('binds the 303 setup exchange (never the readback) once a non-first owner readback proves it', () => {
    const mints = seed()
    assert.equal(bindOwnerCanary(mints, [setup, page, read]), mints[0])
    assert.equal(mints[0]!.mintedInExchangeId, 's')
    assert.equal(mints[0]!.ownerTenant, 'tenant-a')
  })

  it('rejects every unproven shape', () => {
    const shapes: Record<string, RecordedProveExchange[]> = {
      'only the first follow-up echoes': [setup, page],
      'non-PRG 307': [{ ...setup, status: 307 }, page, read],
      'GET setup': [{ ...setup, method: 'GET' }, page, read],
      'probe-tagged setup': [{ ...setup, roleTag: 'probe' }, page, read],
      'probe-tagged readback': [setup, page, { ...read, roleTag: 'probe' }],
      'readback request carries the canary': [
        setup,
        page,
        { ...read, pathAndQuery: `/n?q=${CANARY}` },
      ],
      'readback by another credential': [setup, page, { ...read, credentialFingerprint: 'fz' }],
      'readback non-2xx': [setup, page, { ...read, status: 302 }],
      'another persona sent the canary first': [
        setup,
        page,
        ex({
          exchangeId: 'b',
          seq: 2.5,
          actorPersona: 'org_b',
          actorTenant: 'tenant-b',
          credentialFingerprint: 'fb',
          method: 'POST',
          status: 201,
          roleTag: 'probe',
          usedHandles: ['h1'],
        }),
        read,
      ],
      'anonymous setup': [
        { ...setup, credentialFingerprint: null, actorPersona: 'anonymous', actorTenant: null },
        page,
        read,
      ],
      'login-sink 302 (not the kernel PRG)': [
        { ...setup, status: 302, responseHeaders: { location: '/login' } },
        page,
        read,
      ],
      'cross-origin 303 (not the kernel PRG)': [
        { ...setup, responseHeaders: { location: 'http://elsewhere/n/1' } },
        page,
        read,
      ],
    }
    for (const [name, exchanges] of Object.entries(shapes)) {
      const mints = seed()
      assert.equal(bindOwnerCanary(mints, exchanges), undefined, name)
      assert.equal(mints[0]!.mintedInExchangeId, undefined, name)
    }
  })
})

describe('a 202 Accepted (deferred-commit) owner create binds only on a proving owner readback', () => {
  const accepted = ex({
    exchangeId: 'a',
    seq: 1,
    method: 'POST',
    status: 202,
    roleTag: 'victimSetup',
    responseBody: `{"status":"queued","title":"${CANARY}"}`,
    usedHandles: ['h1'],
  })

  it('a later same-credential owner read serving the canary binds the 202 setup (no flash hop to skip)', () => {
    const mints = seed()
    assert.equal(bindOwnerCanary(mints, [accepted, read]), mints[0])
    assert.equal(mints[0]!.mintedInExchangeId, 'a')
  })

  it('an unproven 202 never binds, even when its own response echoes the canary; the hint names the poll', () => {
    const shapes: Record<string, RecordedProveExchange[]> = {
      'no readback': [accepted],
      'readback before materialization (canary absent)': [
        accepted,
        { ...read, responseBody: '{}' },
      ],
      'readback by another credential': [accepted, { ...read, credentialFingerprint: 'fz' }],
    }
    for (const [name, exchanges] of Object.entries(shapes)) {
      const mints = seed()
      assert.equal(bindOwnerCanary(mints, exchanges), undefined, name)
      const out = missingOwnerCanaryDiagnostic(mints, exchanges, 'read')
      assert.equal(out.reasonCode, 'missing_host_victim_canary', name)
      assert.match(out.hint, /^org_a setup #1 \[victimSetup\] HTTP 202 answered 202 Accepted/, name)
    }
  })

  it('a synchronous 201 create still binds on its own response (unchanged)', () => {
    const mints = seed()
    assert.equal(bindOwnerCanary(mints, [{ ...accepted, status: 201 }]), mints[0])
  })
})
