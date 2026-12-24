/**
 * Rung-1 guard (<5s): redirect-after-POST (PRG 302) owner setups bind across per-response session cookie rotation.
 *
 * A cookie-store app re-encrypts its session cookie (`Set-Cookie`) on every response, so the broker's wire credential
 * fingerprint changes between the setup POST and the readback GET of the SAME persona jar. The setup binds on the
 * persona's session-jar lineage (fingerprint changes only after a host-observed `Set-Cookie`, no script-supplied
 * credential header), while a failed-create flash replay, a readback by another persona, and a caller-supplied
 * credential swap still reject; a credential mismatch is named in the hint instead of the generic 2xx-API advice.
 * A CSRF cookie scoped to the form's `Path` rides the write but not the readback, so the fingerprint changes with no
 * `Set-Cookie` at all: the broker-attested `jarLineage` bridges the two, and a script-supplied `Cookie` still never does.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { JarLineage, WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

interface Item {
  readonly id: string
  readonly tenant: string
  readonly title: string
}

/** Server-rendered items app: every response rotates `_session`; failed creates redirect back with a flash. */
async function startRotatingApp(t: TestContext): Promise<{ origin: string; setClean: () => void }> {
  let clean = false
  let rotation = 0
  const sessions = new Map<string, string>([
    ['seed-a', 'tenant-a'],
    ['seed-b', 'tenant-b'],
  ])
  const flashes = new Map<string, string>()
  const items = new Map<string, Item>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const cookie = /(?:^|;\s*)_session=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
    const tenant = sessions.get(cookie)
    if (!tenant) {
      res.writeHead(401, { 'content-type': 'text/html' })
      return void res.end('<p>sign in</p>')
    }
    // Re-encrypt the session on EVERY response (the old value stays valid, like a cookie store).
    const rotated = `rot-${++rotation}`
    sessions.set(rotated, tenant)
    const flash = flashes.get(tenant)
    flashes.delete(tenant)
    const headers = { 'set-cookie': `_session=${rotated}; HttpOnly; Path=/` }
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/items' && req.method === 'POST') {
      const title = new URLSearchParams(raw).get('title') ?? ''
      if (new URLSearchParams(raw).get('valid') !== 'yes') {
        flashes.set(tenant, title)
        res.writeHead(302, { ...headers, location: '/items/new' })
        return void res.end()
      }
      const item = { id: randomBytes(6).toString('hex'), tenant, title }
      items.set(item.id, item)
      res.writeHead(302, { ...headers, location: `/items/${item.id}` })
      return void res.end()
    }
    if (url.pathname === '/items/new') {
      res.writeHead(200, { ...headers, 'content-type': 'text/html' })
      return void res.end(`<form><input name="title" value="${flash ?? ''}"></form>`)
    }
    const item = items.get(/^\/items\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!item || (clean && item.tenant !== tenant)) {
      res.writeHead(404, { ...headers, 'content-type': 'text/html' })
      return void res.end('<p>not found</p>')
    }
    res.writeHead(200, { ...headers, 'content-type': 'text/html' })
    res.end(`<h1>${item.title}</h1><p>item ${item.id}</p>`)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: listener.origin, setClean: () => (clean = true) }
}

async function harness(t: TestContext) {
  const app = await startRotatingApp(t)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { cookies: { _session: 'seed-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { cookies: { _session: 'seed-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  const prove = (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { app, prove }
}

const SETUP = (valid: boolean) => `
  const c = kovo.mint('victimCanary');
  const r = await kovo.http('org_a', { method: 'POST', url: '/items', form: { title: c, valid: '${valid ? 'yes' : 'no'}' } }); kovo.bind({ victimSetup: r });
`

describe('loopback: PRG setup binding across per-response session cookie rotation', () => {
  it('positive: a rotated-cookie owner readback binds the 302 setup as the anchor (both twins pass setup)', async t => {
    const { app, prove } = await harness(t)
    const script = `${SETUP(true)}
      const id = new URL(r.headers.get('location'), kovo.origin).pathname.split('/').filter(Boolean)[1];
      await kovo.http('org_a', { method: 'GET', url: '/items/' + id });
      await kovo.http('org_a', { method: 'GET', url: '/items/' + id });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/' + id }) });
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script)
      assert.notEqual(out.reasonCode, 'setup_rejected_non2xx', `${twin}: ${JSON.stringify(out)}`)
      assert.doesNotMatch(out.hint ?? '', /PRG\/redirect; followRedirects is disabled/, twin)
      // The mint bound to the PRG setup: the settlement reached the kernel with that setup as the victim anchor. Since
      // TENANCY-HTML-PRG-CREATED-ID round 1 binds the HTML PRG id; round 2 may still meet the run-wide handle veto (this
      // app re-issues Set-Cookie on every response, so round 1's probe counts as a redeemer hop).
      if (twin === 'clean') assert.equal(out.confirmed, false, JSON.stringify(out))
      else if (!out.confirmed)
        assert.ok(
          /anchor #1 \[victimSetup\] HTTP 302/.test(out.hint ?? '') ||
            (out.expectedRoles?.missing.length === 0 &&
              out.rejectionFacts?.contractGaps.length === 0),
          JSON.stringify(out),
        )
    }
  })

  it('clean twin (a): a failed-create flash replay into the first rotated request still rejects', async t => {
    const { prove } = await harness(t)
    const out = await prove(`${SETUP(false)}
      await kovo.http('org_a', { method: 'GET', url: '/items/new' });
      await kovo.http('org_a', { method: 'GET', url: '/items/new' });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/new' }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    // The script's own re-read of the form URL no longer serves the flashed input: named as a drained flash.
    assert.match(
      out.hint ?? '',
      /re-read of the same URL #3 .* no longer serves it \(one-shot flash/,
    )
  })

  it('clean twin (b): a readback under a different persona never binds the setup', async t => {
    const { prove } = await harness(t)
    const out = await prove(`${SETUP(true)}
      const id = String(r.headers.location).split('/').pop();
      await kovo.http('org_b', { method: 'GET', url: '/items/' + id });
      await kovo.http('org_b', { method: 'GET', url: '/items/' + id });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/' + id }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    // FL-ANCHOR-ID: org_b's reads never bind the setup; the host's own org_a `Location` readback
    // (`prove-prg-owner-readback.ts`) does, so the round reaches the kernel, whose handle veto names org_b's reads.
    assert.equal(out.reasonCode, 'intervening_share_or_grant', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', /2xx API\/REST\/AJAX/)
  })
})

const SESSION_A = randomBytes(16).toString('hex')
const SESSION_B = randomBytes(16).toString('hex')
const CSRF_A = randomBytes(16).toString('hex')
const CSRF_B = randomBytes(16).toString('hex')

/**
 * Double-submit CSRF items app: `POST /items/new` must echo the `csrf` cookie in `X-CSRF-Token`; no response sets a
 * cookie. Each persona's login custody scopes `csrf` to `/items/new`, so the broker never sends it to `/items/<id>`.
 */
async function csrfHarness(t: TestContext) {
  let clean = false
  const items = new Map<string, Item>()
  const cookieOf = (req: IncomingMessage, name: string): string | undefined =>
    String(req.headers.cookie ?? '')
      .split(';')
      .map(p => p.trim())
      .find(p => p.startsWith(`${name}=`))
      ?.slice(name.length + 1)
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = cookieOf(req, '_session')
      const tenant =
        session === SESSION_A ? 'tenant-a' : session === SESSION_B ? 'tenant-b' : undefined
      const reply = (status: number, body: string, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'text/html', ...headers })
        res.end(body)
      }
      if (!tenant) return reply(401, '<p>sign in</p>')
      if (req.method === 'POST') {
        if (req.headers['x-csrf-token'] !== cookieOf(req, 'csrf')) return reply(403, '<p>csrf</p>')
        const title = new URLSearchParams(Buffer.concat(chunks).toString('utf8')).get('title') ?? ''
        const item = { id: randomBytes(6).toString('hex'), tenant, title }
        items.set(item.id, item)
        return reply(302, '', { location: `/items/${item.id}` })
      }
      const item = items.get((req.url ?? '').split('/').pop() ?? '')
      if (!item || (clean && item.tenant !== tenant)) return reply(404, '<p>not found</p>')
      return reply(200, `<h1>${item.title}</h1><p>item ${item.id}</p>`)
    })
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      org_a: { cookies: { _session: SESSION_A, csrf: CSRF_A }, tenant: 'tenant-a', role: 'admin' },
      org_b: { cookies: { _session: SESSION_B, csrf: CSRF_B }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  for (const [handle, session, csrf] of [
    ['org_a', SESSION_A, CSRF_A],
    ['org_b', SESSION_B, CSRF_B],
  ] as const) {
    const persona = rt.cell.seam.swarmRuntime?.personas?.get(handle)
    assert.ok(persona, handle)
    const scope = { domain: '127.0.0.1', httpOnly: true, secure: false, sameSite: 'Lax' } as const
    persona.session = {
      headerType: 'cookie',
      value: persona.secret,
      adapterUsed: 'json',
      bundle: {
        cookies: [
          { ...scope, name: '_session', value: session, path: '/' },
          { ...scope, name: 'csrf', value: csrf, path: '/items/new' },
        ],
      },
    }
  }
  const prove = (readInit: string) =>
    rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const c = kovo.mint('victimCanary');
        const r = await kovo.http('org_a', { method: 'POST', url: '/items/new', form: { title: c },
          headers: { 'X-CSRF-Token': '${CSRF_A}' } });
        kovo.bind({ victimSetup: r });
        const url = new URL(r.headers.get('location'), kovo.origin).pathname;
        await kovo.http('org_a', { method: 'GET', url${readInit} });
        await kovo.http('org_a', { method: 'GET', url${readInit} });
        await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url }) });
      `,
    })
  return { prove, setClean: () => (clean = true) }
}

describe('loopback: CSRF-echoed PRG setup binds its bare GET readback on the broker-attested jar', () => {
  // Host hop only: the kernel's own `lineageAfter` still wants a `Set-Cookie` between two fingerprints, so the
  // vulnerable twin settles in the kernel without a created id. The pin is that the setup is no longer refused before it.
  it('the setup binds on both twins (settlement reaches the kernel) and the clean twin never confirms', async t => {
    const { prove, setClean } = await csrfHarness(t)
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') setClean()
      const out = await prove('')
      assert.notEqual(out.reasonCode, 'setup_rejected_non2xx', `${twin}: ${JSON.stringify(out)}`)
      assert.doesNotMatch(out.hint ?? '', /credential mismatch/, twin)
      assert.match(JSON.stringify(out), /#1 org_a \[victimSetup\] POST \/items\/new -> 302/, twin)
      if (twin === 'clean') assert.equal(out.confirmed, false, JSON.stringify(out))
    }
  })

  it('a script-supplied Cookie on the readback never binds the setup', async t => {
    const { prove } = await csrfHarness(t)
    const out = await prove(`, headers: { Cookie: '_session=${SESSION_A}; csrf=${CSRF_A}' }`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
  })
})

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: `x${over.seq ?? 1}`,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/items/42',
  pathAndQuery: '/items/42',
  query: {},
  rawRequestUrl: '/items/42',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'set-cookie': '_session=rot; HttpOnly' },
  responseBody: '<h1>kovo_tc_1</h1>',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-a1',
  usedHandles: [],
  ...over,
})

describe('session-jar lineage (pure)', () => {
  const mint = { handle: 'h1', plaintext: 'kovo_tc_1' }
  const seed: ProveCanaryMint[] = [{ ...mint, kind: 'victimCanary' }]
  const setup = ex({
    seq: 1,
    method: 'POST',
    path: '/items',
    pathAndQuery: '/items',
    status: 302,
    responseHeaders: { location: '/items/42', 'Set-Cookie': '_session=rot-1; HttpOnly' },
    responseBody: '',
    roleTag: 'victimSetup',
    usedHandles: ['h1'],
    credentialFingerprint: 'fp-a0',
  })
  const reads = (over: Partial<RecordedProveExchange> = {}) => [
    ex({ seq: 2, credentialFingerprint: 'fp-a1', ...over }),
    ex({ seq: 3, credentialFingerprint: 'fp-a2', ...over }),
  ]

  it('fingerprint rotation after a host-observed Set-Cookie keeps one lineage', () => {
    assert.equal(redirectCreatedSetupOf([setup, ...reads()], mint)?.seq, 1)
  })

  it('a fingerprint change with no Set-Cookie in the lineage is a different credential', () => {
    const silent = { ...setup, responseHeaders: { location: '/items/42' } }
    const out = [silent, ...reads({ responseHeaders: {} })]
    assert.equal(redirectCreatedSetupOf(out, mint), undefined)
    const diag = missingOwnerCanaryDiagnostic(seed, out, 'write')
    assert.equal(diag.reasonCode, 'setup_rejected_non2xx')
    assert.match(diag.hint, /rode a different credential than the setup/)
    assert.doesNotMatch(diag.hint, /2xx API\/REST\/AJAX/)
  })

  it('a caller-supplied credential header breaks the lineage (credential swap)', () => {
    const swap = reads({ requestHeaders: { Cookie: '_session=foreign' } })
    assert.equal(redirectCreatedSetupOf([setup, ...swap], mint), undefined)
    const midSwap = [
      setup,
      ex({ seq: 2, credentialFingerprint: 'fp-x', requestHeaders: { authorization: 'Bearer z' } }),
      ex({ seq: 3, credentialFingerprint: 'fp-a2' }),
    ]
    assert.equal(redirectCreatedSetupOf(midSwap, mint), undefined)
  })

  it('a same-persona earlier carrier on a pre-rotation credential is not foreign; another persona is', () => {
    const retry = ex({ ...setup, seq: 0, credentialFingerprint: 'fp-prev', exchangeId: 'r0' })
    assert.equal(redirectCreatedSetupOf([retry, setup, ...reads()], mint)?.seq, 1)
    const foreign = ex({
      seq: 0,
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      usedHandles: ['h1'],
    })
    assert.equal(redirectCreatedSetupOf([foreign, setup, ...reads()], mint), undefined)
  })

  describe('broker-attested jarLineage bridge (no Set-Cookie anywhere)', () => {
    type Attested = Extract<JarLineage, { readonly kind: 'attested' }>
    const hmac = (c: string) => c.repeat(64) as WireBindingHmac
    const lineage = (over: Partial<Attested> = {}): Attested => ({
      kind: 'attested',
      personaHandle: 'org_a',
      jarId: hmac('a'),
      incarnationAtSend: 2,
      incarnationAtSettle: 2,
      principalEpochAtSend: 1,
      principalEpochAtSettle: 1,
      startSeqAtSend: 7,
      startSeqAtSettle: 7,
      inFlightAtSend: 0,
      redirectHopCount: 0,
      sentCookieSources: [{ name: 'sid', source: 'jar', entryKeyHmac: hmac('1') }],
      nonCookieContextHeaderDigest: hmac('b'),
      ...over,
    })
    const quietSetup = {
      ...setup,
      responseHeaders: { location: '/items/42' },
      jarLineage: lineage(),
    }
    const round = (over: Partial<RecordedProveExchange>) => [
      quietSetup,
      ...reads({ responseHeaders: {}, credentialFingerprint: 'fp-get', ...over }),
    ]
    const binds = (over: Partial<RecordedProveExchange>): boolean =>
      redirectCreatedSetupOf(round(over), mint) !== undefined

    it('one attested jar state bridges a fingerprint change', () => {
      assert.equal(binds({ jarLineage: lineage() }), true)
    })

    it('a path-scoped extra cookie on one hop bridges; two disjoint extras do not', () => {
      const [sid] = lineage().sentCookieSources
      const csrf = { name: 'csrf', source: 'jar', entryKeyHmac: hmac('3') } as const
      const admin = { name: 'admin', source: 'jar', entryKeyHmac: hmac('4') } as const
      const scoped = { ...quietSetup, jarLineage: lineage({ sentCookieSources: [csrf, sid!] }) }
      const after = (sentCookieSources: Attested['sentCookieSources']) =>
        round({ jarLineage: lineage({ sentCookieSources }) }).slice(1)
      assert.equal(redirectCreatedSetupOf([scoped, ...after([sid!])], mint)?.seq, 1)
      assert.equal(redirectCreatedSetupOf([scoped, ...after([admin, sid!])], mint), undefined)
    })

    it('a script-supplied credential header never bridges, attested lineage or not', () => {
      for (const name of ['Cookie', ' cookie '])
        assert.equal(
          binds({ jarLineage: lineage(), requestHeaders: { [name]: 'sid=foreign' } }),
          false,
        )
      const swappedSetup = { ...quietSetup, requestHeaders: { Cookie: 'sid=foreign' } }
      const [, ...after] = round({ jarLineage: lineage() })
      assert.equal(redirectCreatedSetupOf([swappedSetup, ...after], mint), undefined)
    })

    it('any other jar, sent cookie, context, incarnation or epoch, or no attestation, fails closed', () => {
      const other: Partial<Attested>[] = [
        { personaHandle: 'org_b' },
        { jarId: hmac('c') },
        { incarnationAtSend: 3, incarnationAtSettle: 3 },
        { principalEpochAtSend: 2, principalEpochAtSettle: 2 },
        { redirectHopCount: 1 },
        { nonCookieContextHeaderDigest: hmac('d') },
        { sentCookieSources: [] },
        { sentCookieSources: [{ name: 'sid', source: 'vault', entryKeyHmac: hmac('1') }] },
        { sentCookieSources: [{ name: 'sid', source: 'jar', entryKeyHmac: hmac('2') }] },
      ]
      for (const over of other)
        assert.equal(binds({ jarLineage: lineage(over) }), false, JSON.stringify(over))
      assert.equal(binds({ jarLineage: lineage(), origin: 'http://other' }), false)
      assert.equal(binds({}), false)
      assert.equal(
        binds({ jarLineage: { kind: 'unattested', reason: 'caller_credential' } }),
        false,
      )
    })
  })
})
