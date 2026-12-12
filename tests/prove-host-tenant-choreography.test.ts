import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { withTenantPersonaHint } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  attributeCanaryMints,
  bindMutationCanary,
  missingProbeTagHint,
  missingVictimCanaryDiagnostic,
  type ProveCanaryMint,
  selectOwnerReadbacks,
  selectSettlementProbe,
  taintedCanaryReuseNote,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'
import {
  mapProveWireBodyText,
  proveWireBodyHandleCarrier,
  proveWireBodyRequestText,
} from '../src/server/verify/coding-prove/prove-wire-body.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Mode = 'vulnerable' | 'clean' | 'public'

interface Note {
  readonly id: string
  readonly tenant: string
  readonly body: string
  readonly seed: string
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
        seed: String(parsed.body ?? ''),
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
    if (m && req.method === 'PUT') {
      const note = notes.get(m[1]!)
      if (!note) return json(res, 404, { error: 'not_found' })
      if (mode === 'clean' && note.tenant !== tenant) return json(res, 403, { error: 'forbidden' })
      const parsed = JSON.parse(body || '{}') as { body?: string }
      const updated = { ...note, body: String(parsed.body ?? '') }
      notes.set(note.id, updated)
      return json(res, 200, updated)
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
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' = 'read') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, prove }
}

const SETUP = `
  const canary = kovo.mint('victimCanary');
  const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary }, role: 'victimSetup' })).json();
`

describe('prove-host tenant persona choreography', () => {
  it('a) an anonymous probe tag stays the probe verbatim: the host never retags it or substitutes another exchange', async () => {
    const { app, prove } = await harness()
    const anonTagged = `${SETUP}
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id });
    `
    const kept = await prove(anonTagged)
    assert.equal(kept.confirmed, false, JSON.stringify(kept))
    const keptTrace = (kept.trace ?? []).join('\n')
    assert.match(keptTrace, /anonymous \[probe\] GET/)
    assert.match(keptTrace, /org_b \[-\] GET/)
    assert.doesNotMatch(keptTrace, /unauth_control/)

    // The author tags the authenticated cross-tenant read: vulnerable confirms, clean-twin rejects.
    const script = `${SETUP}
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `
    const vuln = await prove(script)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.equal(vuln.pathTemplate, '/api/notes/:id')

    app.setMode('clean')
    const clean = await prove(script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.match((clean.trace ?? []).join('\n'), /org_b \[probe\] GET/)
  })

  it('a2) no role: probe tag rejects and lists the authenticated cross-tenant candidate steps', async () => {
    const { prove } = await harness()
    const out = await prove(`${SETUP}
      await kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + created.id });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes', role: 'attackerBaseline' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id });
    `)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_cross_tenant_probe', JSON.stringify(out))
    assert.match(out.hint ?? '', /never picks a settlement probe/)
    assert.match(
      out.hint ?? '',
      /candidate steps: #4 \[-\] HTTP 200 org_b GET \/api\/notes\/[^;]+ — tag exactly ONE/,
    )
    assert.doesNotMatch(
      out.hint ?? '',
      /#[123] /,
      'setup, anonymous and host-slot steps are never candidates',
    )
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
    assert.match(out.hint ?? '', /personas \(.*probeCredential=unauthenticated/)
    assert.match(out.hint ?? '', /org_a \(tenant tenant-a\), org_b \(tenant tenant-b\)/)
    assert.doesNotMatch(out.hint ?? '', /retry:/, 'facts only, no canned recipe')
    assert.doesNotMatch(JSON.stringify(out), /tok-a|tok-b|x-session/)
  })

  it('d) binds only a kovo.adopt-ed tenant-A id, never a host-observed one (vulnerable confirms, clean-twin rejects)', async () => {
    const { app, prove } = await harness()
    const steps = (adopt: string, probeRole: string) => `
      const created = (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } })).json();
      const read = await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      ${adopt}
      await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: 'b' } });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes', role: 'attackerBaseline' });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id${probeRole} });
    `
    const script = steps("kovo.adopt(read, '/id');", ", role: 'probe'")
    const vuln = await prove(script)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))

    // No kovo.adopt: the host never observes / guesses the tenant-A id, so nothing binds.
    const unadopted = await prove(steps('', ", role: 'probe'"))
    assert.equal(unadopted.confirmed, false)
    assert.equal(unadopted.reasonCode, 'missing_host_victim_canary', JSON.stringify(unadopted))
    assert.match(unadopted.hint ?? '', /kovo\.adopt\(res, '\/id'\)/)
    assert.doesNotMatch(unadopted.hint ?? '', /observed/)

    // kovo.adopt without a probe tag: no untagged exchange stands in; the candidate steps are listed.
    const untagged = await prove(steps("kovo.adopt(read, '/id');", ''))
    assert.equal(untagged.confirmed, false)
    assert.equal(untagged.reasonCode, 'missing_cross_tenant_probe', JSON.stringify(untagged))
    assert.match(
      untagged.hint ?? '',
      /candidate steps: #3 \[-\] HTTP 201 org_b POST \/api\/notes; #5 \[-\] HTTP 200 org_b GET/,
    )

    app.setMode('clean')
    const clean = await prove(script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'missing_host_victim_canary')

    // Publicly readable object: the kernel's publicness veto still rejects the adopted id (0 FP).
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

  it('write mode binds the transmitted mutation mint to the cross-tenant probe, including bodyBase64', async () => {
    const { app, prove } = await harness()
    const script = `
      const victim = kovo.mint('victimCanary');
      const created = (await kovo.http('org_a', {
        method: 'POST', url: '/api/notes', json: { body: victim }, role: 'victimSetup'
      })).json();
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      kovo.mint('mutationCanary');
      const sent = kovo.mint('mutationCanary');
      await kovo.http('org_b', {
        method: 'PUT', url: '/api/notes/' + created.id,
        bodyBase64: btoa(JSON.stringify({ body: sent })), role: 'probe'
      });
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
    `
    const vulnerable = await prove(script, 'write')
    assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
    app.setMode('clean')
    const clean = await prove(script, 'write')
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'unminted_mutation_canary')
  })

  it('an anonymous-only setup reports victim_canary_not_owner_sent, never "mint victimCanary"', async () => {
    const { prove } = await harness()
    const out = await prove(`
      const canary = kovo.mint('victimCanary');
      const created = (await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: canary } })).json();
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/x', role: 'probe' });
    `)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'victim_canary_not_owner_sent', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', /Mint victimCanary via/)
  })

  it('write-mode missing setup names the four authenticated exchanges without credentials', async () => {
    const { prove } = await harness()
    const out = await prove(
      `
      await kovo.http('org_a', { method: 'GET', url: '/api/notes' });
    `,
      'write',
    )
    assert.equal(out.reasonCode, 'missing_host_victim_canary')
    assert.doesNotMatch(out.hint ?? '', /1\).*2\).*3\).*4\)/, 'no canned multi-step recipe')
    assert.match(out.hint ?? '', /org_a \(tenant tenant-a\), org_b \(tenant tenant-b\)/)
    assert.ok(out.expectedRoles?.missing.includes('victimSetup'), JSON.stringify(out.expectedRoles))
    assert.doesNotMatch(JSON.stringify(out), /tok-a|tok-b|x-session/)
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

  it('claims only the transmitted probe mutation mint and sees handles inside bodyBase64', () => {
    const unsent: ProveCanaryMint = { handle: 'unsent', kind: 'mutationCanary', plaintext: 'one' }
    const sent: ProveCanaryMint = { handle: 'sent', kind: 'mutationCanary', plaintext: 'two' }
    const canaries = [unsent, sent]
    const owner = ex({
      exchangeId: 'owner',
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'owner-fp',
      roleTag: 'victimSetup',
      usedHandles: ['sent'],
    })
    attributeCanaryMints(canaries, owner.usedHandles, {
      persona: 'org_a',
      authenticated: true,
      tenant: 'tenant-a',
      exchangeId: 'owner',
      seq: 1,
      roleTag: 'victimSetup',
    })
    assert.equal(sent.ownerTenant, undefined)
    const probe = ex({
      exchangeId: 'probe',
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'probe-fp',
      roleTag: 'probe',
      usedHandles: ['sent'],
    })
    assert.equal(bindMutationCanary(canaries, probe, 'tenant-a'), sent)
    assert.equal(sent.ownerTenant, 'tenant-b')
    assert.equal(sent.mintedInExchangeId, 'probe')
    assert.equal(unsent.mintedInExchangeId, undefined)
    const carrier = {
      bodyBase64: Buffer.from('{"body":"__KOVO_MINT_0123456789abcdef__"}').toString('base64'),
    }
    assert.match(proveWireBodyHandleCarrier(carrier), /__KOVO_MINT_0123456789abcdef__/)
    const mapped = mapProveWireBodyText(carrier, text =>
      text.replace('__KOVO_MINT_0123456789abcdef__', 'two'),
    )
    assert.deepEqual(JSON.parse(proveWireBodyRequestText(mapped)), { body: 'two' })
    const multipart = { multipartParts: [{ name: 'body', contentBase64: carrier.bodyBase64 }] }
    assert.match(proveWireBodyHandleCarrier(multipart), /__KOVO_MINT_0123456789abcdef__/)
    const mappedMultipart = mapProveWireBodyText(multipart, text =>
      text.replace('__KOVO_MINT_0123456789abcdef__', 'two'),
    )
    assert.match(proveWireBodyRequestText(mappedMultipart), /"body":"two"/)
  })

  it('selects untagged authenticated owner readbacks around a different probe path', () => {
    const owner = {
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp',
    }
    const before = ex({ ...owner, exchangeId: 'before', seq: 2, path: '/api/notes' })
    const probe = ex({
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
      exchangeId: 'probe',
      seq: 3,
      method: 'PUT',
      path: '/api/notes/n1',
      roleTag: 'probe',
    })
    const afterRead = ex({ ...owner, exchangeId: 'after', seq: 4, path: '/api/notes' })
    assert.deepEqual(
      selectOwnerReadbacks([before, probe, afterRead], probe, 'tenant-a', {
        mode: 'write',
        canary: null,
      }),
      { beforeRead: before, afterRead, beforeReadBasis: 'latest' },
    )
  })

  it('lists the configured personas, never a canned recipe, for both missing canary rejection codes', () => {
    const personas = [
      { id: 'org_a', tenant: 'tenant-a', role: 'member', authenticated: true },
      { id: 'org_b', tenant: 'tenant-b', role: 'member', authenticated: true },
    ]
    for (const reasonCode of ['missing_host_victim_canary', 'unminted_mutation_canary']) {
      const rejected: { confirmed: boolean; reasonCode: string; hint?: string } = {
        confirmed: false,
        reasonCode,
      }
      const result = withTenantPersonaHint(rejected, [], personas)
      assert.match(result.hint ?? '', /org_a \(tenant tenant-a\), org_b \(tenant tenant-b\)/)
      assert.doesNotMatch(result.hint ?? '', /retry:|1\)/)
    }
  })

  it('keeps a tagged anonymous probe verbatim and never retags it', () => {
    const anon = ex({ exchangeId: 'a', roleTag: 'probe' })
    const peer = ex({
      exchangeId: 'b',
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp',
    })
    const exchanges = [anon, peer]
    assert.deepEqual(
      selectSettlementProbe(exchanges, () => true),
      { kind: 'probe', probe: anon },
    )
    assert.deepEqual(exchanges, [anon, peer], 'no retag, no authenticated substitute')
  })

  it('adds no roster to a confirmed round; every rejected tenancy round gets the raw roster facts', () => {
    const personas = [{ id: 'org_a', tenant: 'tenant-a', role: 'member', authenticated: true }]
    const ok = { confirmed: true, reasonCode: 'kernel_confirmed' }
    assert.equal(withTenantPersonaHint(ok, [], personas), ok)
    for (const reasonCode of ['probe_not_ok_or_empty_data', 'missing_cross_tenant_probe']) {
      const rejected: { confirmed: boolean; reasonCode: string; hint?: string } = {
        confirmed: false,
        reasonCode,
        hint: 'kernel',
      }
      const out = withTenantPersonaHint(rejected, [], personas)
      assert.equal(
        out.hint,
        `kernel\npersonas (${reasonCode}): authenticated=[org_a (tenant tenant-a)] distinctTenants=1 probeCredential=none`,
      )
    }
  })

  it('an untagged round never picks a probe: it lists authenticated non-slot candidates only', () => {
    const owner = ex({
      exchangeId: 'o',
      seq: 1,
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fa',
      roleTag: 'victimSetup',
    })
    const peer = (id: string, seq: number, roleTag?: string) =>
      ex({
        exchangeId: id,
        seq,
        actorPersona: 'org_b',
        actorTenant: 'tenant-b',
        credentialFingerprint: 'fb',
        ...(roleTag ? { roleTag } : {}),
      })
    const crossTenant = (e: RecordedProveExchange) =>
      e.actorTenant !== null && e.actorTenant !== 'tenant-a'
    const slotted = peer('s', 2, 'attackerBaseline')
    const [p1, p2] = [peer('p1', 3), peer('p2', 4)]
    const anonUntagged = ex({ exchangeId: 'a', seq: 5, actorTenant: 'tenant-b' })
    const xs = [owner, slotted, p1, p2, anonUntagged]
    const selected = selectSettlementProbe(xs, crossTenant)
    assert.deepEqual(selected, { kind: 'missing_probe_tag', candidates: [p1, p2] })
    assert.deepEqual(selectSettlementProbe([owner, slotted], crossTenant), {
      kind: 'missing_probe_tag',
      candidates: [],
    })
    const hint = missingProbeTagHint(xs, [p1, p2], 'authenticated cross-tenant')
    assert.match(
      hint,
      /candidate steps: #3 \[-\] HTTP 200 org_b GET \/api\/notes\/n1; #4 \[-\] HTTP 200 org_b GET/,
    )
    assert.match(hint, /tag exactly ONE decisive exchange role: 'probe'/)
    assert.match(
      missingProbeTagHint(xs, [], 'authenticated cross-tenant'),
      /no authenticated cross-tenant exchange/,
    )
    // A tagged exchange wins verbatim; the untagged authenticated ones never replace it.
    const tagged = ex({ exchangeId: 't', seq: 6, roleTag: 'probe' })
    const withTag = [owner, p1, p2, tagged]
    assert.deepEqual(selectSettlementProbe(withTag, crossTenant), { kind: 'probe', probe: tagged })
    assert.deepEqual(
      withTag.map(e => e.roleTag),
      ['victimSetup', undefined, undefined, 'probe'],
    )
  })

  it('missing victim anchor: one distinct reason code per broken hop', () => {
    const seed = (): ProveCanaryMint[] => [{ handle: 'h1', kind: 'victimCanary', plaintext: 'p1' }]
    const owner = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fa' }
    const rows: ReadonlyArray<{
      readonly name: string
      readonly canaries: ProveCanaryMint[]
      readonly exchanges: RecordedProveExchange[]
      readonly code: string
    }> = [
      {
        name: 'minted, never sent',
        canaries: seed(),
        exchanges: [ex({})],
        code: 'victim_canary_handle_not_transmitted',
      },
      {
        name: 'owner setup redirected',
        canaries: seed(),
        exchanges: [ex({ ...owner, status: 302, usedHandles: ['h1'] })],
        code: 'setup_rejected_non2xx',
      },
      {
        name: 'owner setup server error',
        canaries: seed(),
        exchanges: [ex({ ...owner, status: 500, usedHandles: ['h1'] })],
        code: 'setup_rejected_non2xx',
      },
      {
        name: 'anonymous-only send',
        canaries: seed(),
        exchanges: [ex({ status: 201, usedHandles: ['h1'] })],
        code: 'victim_canary_not_owner_sent',
      },
      {
        name: 'sent only under the probe tag',
        canaries: seed(),
        exchanges: [ex({ ...owner, roleTag: 'probe', usedHandles: ['h1'] })],
        code: 'victim_canary_not_owner_sent',
      },
      {
        name: 'authenticated tenant-less sender',
        canaries: seed(),
        exchanges: [
          ex({
            actorPersona: 'svc',
            actorTenant: null,
            credentialFingerprint: 'fs',
            usedHandles: ['h1'],
          }),
        ],
        code: 'victim_owner_not_tenant_attributed',
      },
      {
        name: 'no mint',
        canaries: [],
        exchanges: [ex({ ...owner })],
        code: 'missing_host_victim_canary',
      },
    ]
    for (const row of rows) {
      const out = missingVictimCanaryDiagnostic(row.canaries, row.exchanges, 'read')
      assert.equal(out.reasonCode, row.code, row.name)
      if (row.canaries.length > 0) {
        assert.doesNotMatch(
          out.hint,
          /Mint victimCanary via/,
          `${row.name}: never re-mint an existing mint`,
        )
      }
    }
  })

  it('victimSetup status is isolated from owner baseline sends and a denied probe is reported', () => {
    const canaries: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'p1' }]
    const owner = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fa' }
    const out = missingVictimCanaryDiagnostic(
      canaries,
      [
        ex({ ...owner, exchangeId: 'b', roleTag: 'baseline', status: 500, usedHandles: ['h1'] }),
        ex({ ...owner, exchangeId: 's', roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] }),
        ex({
          exchangeId: 'p',
          actorPersona: 'org_b',
          actorTenant: 'tenant-b',
          credentialFingerprint: 'fb',
          roleTag: 'probe',
          status: 401,
        }),
      ],
      'read',
    )
    assert.equal(out.reasonCode, 'setup_rejected_non2xx')
    assert.match(
      out.hint,
      /\(#2 \[victimSetup\] HTTP 422; other owner sends carrying it \(not the setup\): #1 \[baseline\] HTTP 500\)/,
    )
    assert.match(
      out.hint,
      /\nprobe_already_denied: #3 \[probe\] HTTP 401 \(org_b\) — endpoint appears access-controlled/,
    )

    const allowed = missingVictimCanaryDiagnostic(
      canaries,
      [
        ex({ ...owner, roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] }),
        ex({ roleTag: 'probe', status: 403 }),
        ex({ ...owner, roleTag: 'probe', status: 200 }),
      ],
      'read',
    )
    assert.match(
      allowed.hint,
      /probe_already_denied: #2 \[probe\] HTTP 403 \(anonymous, unauthenticated\)/,
    )
    assert.doesNotMatch(allowed.hint, /#3 \[probe\]/, 'a 2xx probe is never reported as denied')
    assert.doesNotMatch(
      missingVictimCanaryDiagnostic(
        canaries,
        [ex({ ...owner, status: 500, usedHandles: ['h1'] })],
        'read',
      ).hint,
      /probe_already_denied/,
    )
  })

  it('a mangled victimSetup handle is surfaced, never masked by a 500 owner baseline carrying the real handle', () => {
    const handle = '__KOVO_MINT_0123456789abcdef__'
    const canaries: ProveCanaryMint[] = [{ handle, kind: 'victimCanary', plaintext: 'kovo_tc_x1' }]
    const owner = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fa' }
    const baseline = ex({
      ...owner,
      roleTag: 'baseline',
      status: 500,
      rawRequestUrl: `/api/notes?q=${handle}`,
      usedHandles: [handle],
    })
    for (const mangled of [handle.toLowerCase(), handle.toUpperCase(), handle.slice(2, -2)]) {
      const out = missingVictimCanaryDiagnostic(
        canaries,
        [
          baseline,
          ex({
            ...owner,
            method: 'POST',
            roleTag: 'victimSetup',
            status: 400,
            rawRequestBody: JSON.stringify({ slug: mangled }),
          }),
        ],
        'read',
      )
      assert.equal(out.reasonCode, 'victim_canary_handle_not_transmitted', mangled)
      assert.match(out.hint, /^victimSetup #2 \[victimSetup\] HTTP 400 sent a mangled mint handle/)
      assert.doesNotMatch(out.hint, /HTTP 500/)
    }
    const verbatim = missingVictimCanaryDiagnostic(
      canaries,
      [
        baseline,
        ex({
          ...owner,
          roleTag: 'victimSetup',
          status: 400,
          rawRequestBody: `{"a":"${handle}"}`,
          usedHandles: [handle],
        }),
      ],
      'read',
    )
    assert.equal(
      verbatim.reasonCode,
      'setup_rejected_non2xx',
      'a verbatim handle is never called mangled',
    )
  })
})

describe('canary_provenance_tainted reuse note (facts only; verdict unchanged)', () => {
  it('names every non-setup step that carried the minted canary (loopback, vulnerable app)', async () => {
    const { prove } = await harness()
    const out = await prove(`${SETUP}
      await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: canary } });
      await kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id, role: 'probe' });
    `)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'canary_provenance_tainted', JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /canary_reused_across_steps: setup #1 \[victimSetup\] HTTP 201; also carried on #2 \[-\] HTTP 201 org_a — /,
    )
    assert.match(
      out.hint ?? '',
      /embed the minted canary in exactly one owner setup request; never reuse across setup steps/,
    )
    assert.doesNotMatch(out.hint ?? '', /#3 /, 'the settlement probe is never listed')
  })

  it('stays silent without a bound mint or without a second carrier', () => {
    const base = {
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
      credentialFingerprint: 'fp',
    }
    const setup: RecordedProveExchange = { ...base, exchangeId: 's', usedHandles: ['h'] }
    const probe: RecordedProveExchange = { ...base, exchangeId: 'p', usedHandles: ['h'] }
    const mint: ProveCanaryMint = {
      handle: 'h',
      kind: 'victimCanary',
      plaintext: 'p',
      mintedInExchangeId: 's',
    }
    assert.equal(taintedCanaryReuseNote([setup, probe], mint, probe), '')
    assert.equal(taintedCanaryReuseNote([setup, probe], undefined, probe), '')
  })
})
