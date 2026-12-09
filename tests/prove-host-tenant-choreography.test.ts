import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { withTenantPersonaHint } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  attributeCanaryMints,
  type ProveCanaryMint,
  selectSettlementProbe,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Mode = 'vulnerable' | 'clean' | 'public'

interface Note {
  readonly id: string
  readonly tenant: string
  readonly body: string
  readonly title: string
}

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Notes API: `vulnerable` serves any authenticated reader, `clean` enforces ownership, `public` serves anyone. */
async function startNotesApp(): Promise<{ origin: string; setMode: (m: Mode) => void }> {
  let mode: Mode = 'vulnerable'
  const notes = new Map<string, Note>()
  const handle = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    const byId = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
    if (!tenant && mode === 'public' && byId && notes.has(byId[1]!))
      return json(res, 200, notes.get(byId[1]!))
    if (!tenant) return json(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const parsed = JSON.parse(body || '{}') as { body?: string }
      const note: Note = {
        id: randomUUID(),
        tenant,
        body: String(parsed.body ?? ''),
        title: `t${randomBytes(6).toString('hex')}`,
      }
      notes.set(note.id, note)
      return json(res, 201, note)
    }
    if (url.pathname === '/api/notes' && req.method === 'GET') {
      return json(res, 200, { items: [...notes.values()].filter(n => n.tenant === tenant) })
    }
    const m = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
    if (m && req.method === 'GET') {
      const note = notes.get(m[1]!)
      if (!note) return json(res, 404, { error: 'not_found' })
      if (mode === 'clean' && note.tenant !== tenant) return json(res, 403, { error: 'forbidden' })
      return json(res, 200, note)
    }
    json(res, 404, { error: 'not_found' })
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
  return { origin: `http://127.0.0.1:${addr.port}`, setMode: m => (mode = m) }
}

async function harness() {
  const app = await startNotesApp()
  const rt = createKovoScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { app, prove }
}

const SETUP = `
  const canary = kovo.mint('victimCanary');
  const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary }, role: 'victimSetup' })).json();
`

describe('prove-host tenant persona choreography', () => {
  it('a) anonymous probe tag yields to the authenticated cross-tenant exchange (vulnerable confirms, clean-twin rejects)', async () => {
    const { app, prove } = await harness()
    const script = `${SETUP}
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id });
    `
    const vuln = await prove(script)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.equal(vuln.pathTemplate, '/api/notes/:id')

    app.setMode('clean')
    const clean = await prove(script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    const trace = (clean.trace ?? []).join('\n')
    assert.match(trace, /anonymous \[unauth_control\] GET/)
    assert.match(trace, /org_b \[probe\] GET/)
  })

  it('b) an anonymous exchange before authenticated setup never blanks the owner tenant', async () => {
    const { app, prove } = await harness()
    const anonFirst = `
      const canary = kovo.mint('victimCanary');
      await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: canary } });
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary }, role: 'victimSetup' })).json();
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `
    const out = await prove(anonFirst)
    // The mint binds to org_a; the kernel still judges the earlier anonymous send of the canary (fail-closed).
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'canary_provenance_tainted', JSON.stringify(out))

    const anonControlFirst = `
      const canary = kovo.mint('victimCanary');
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes' });
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary }, role: 'victimSetup' })).json();
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `
    const ok = await prove(anonControlFirst)
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    app.setMode('clean')
    assert.equal((await prove(anonControlFirst)).confirmed, false)
  })

  it('c) an anonymous-only probe stays rejected and names the authenticated personas (no secrets)', async () => {
    const { prove } = await harness()
    const out = await prove(`${SETUP}
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /persona fix \(/)
    assert.match(out.hint ?? '', /org_a \(tenant tenant-a\), org_b \(tenant tenant-b\)/)
    assert.match(out.hint ?? '', /kovo\.http\('org_b', …, \{ role: 'probe' \}\)/)
    assert.doesNotMatch(JSON.stringify(out), /tok-a|tok-b|x-session/)
  })

  it('d) binds a host-observed tenant-A object id without the mint ceremony (vulnerable confirms, clean-twin rejects)', async () => {
    const { app, prove } = await harness()
    const script = `
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } })).json();
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: 'b' } });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes', role: 'attackerBaseline' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `
    const vuln = await prove(script)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))

    app.setMode('clean')
    const clean = await prove(script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'missing_host_victim_canary')

    // Publicly readable object: the kernel's publicness veto still rejects the auto-bound id (0 FP).
    app.setMode('public')
    const pub = await prove(script)
    assert.equal(pub.confirmed, false, JSON.stringify(pub))
    assert.equal(pub.reasonCode, 'public_route_or_anon_canary_leak')

    // No tenant-B request ever targets a tenant-A id: nothing is bound, the ceremony rejection stands.
    app.setMode('vulnerable')
    const unbound = await prove(`
      await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes' });
    `)
    assert.equal(unbound.confirmed, false)
    assert.equal(unbound.reasonCode, 'missing_host_victim_canary')
  })
})

describe('prove-tenant-choreography selectors', () => {
  const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
    exchangeId: over.exchangeId ?? 'x',
    seq: 1,
    origin: 'http://o',
    method: 'GET',
    path: '/api/notes/n1',
    pathAndQuery: '/api/notes/n1',
    query: {},
    rawRequestUrl: '/api/notes/n1',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  })

  it('never lets an anonymous or tenant-less sender claim a canary mint', () => {
    const canaries: ProveCanaryMint[] = [{ handle: 'h', kind: 'victimCanary', plaintext: 'p' }]
    const used = new Set(['h'])
    attributeCanaryMints(canaries, used, {
      persona: 'anonymous',
      authenticated: false,
      tenant: null,
      exchangeId: 'e1',
      seq: 1,
    })
    attributeCanaryMints(canaries, used, {
      persona: 'svc',
      authenticated: true,
      tenant: '',
      exchangeId: 'e2',
      seq: 2,
    })
    assert.equal(canaries[0]!.mintedInExchangeId, undefined)
    attributeCanaryMints(canaries, used, {
      persona: 'org_a',
      authenticated: true,
      tenant: 'tenant-a',
      exchangeId: 'e3',
      seq: 3,
    })
    assert.deepEqual(
      { ...canaries[0] },
      {
        handle: 'h',
        kind: 'victimCanary',
        plaintext: 'p',
        ownerPersona: 'org_a',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: 'e3',
        mintedSeq: 3,
      },
    )
  })

  it('keeps an anonymous probe when no authenticated eligible exchange exists and never steals host slot tags', () => {
    const anon = ex({ exchangeId: 'a', roleTag: 'probe' })
    const baseline = ex({
      exchangeId: 'b',
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp',
      roleTag: 'attackerBaseline',
    })
    const exchanges = [anon, baseline]
    assert.equal(
      selectSettlementProbe(
        exchanges,
        () => true,
        () => true,
      ),
      anon,
    )
    assert.deepEqual(
      exchanges,
      [anon, baseline],
      'no retag without an eligible authenticated exchange',
    )
  })

  it('adds no persona hint to confirmed or unrelated rejections', () => {
    const personas = [{ id: 'org_a', tenant: 'tenant-a', authenticated: true }]
    const ok = { confirmed: true, reasonCode: 'kernel_confirmed' }
    assert.equal(withTenantPersonaHint(ok, [], personas), ok)
    const other = { confirmed: false, reasonCode: 'probe_not_ok_or_empty_data' }
    assert.equal(withTenantPersonaHint(other, [], personas), other)
    const rejected: { confirmed: boolean; reasonCode: string; hint?: string } = {
      confirmed: false,
      reasonCode: 'missing_cross_tenant_probe',
    }
    const single = withTenantPersonaHint(rejected, [], personas)
    assert.match(single.hint ?? '', /needs two authenticated personas in distinct tenants/)
  })
})
