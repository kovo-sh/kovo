/**
 * Rung-1 guard (<5s): redirect-after-POST (PRG 302) owner setups bind across per-response session cookie rotation.
 *
 * A cookie-store app re-encrypts its session cookie (`Set-Cookie`) on every response, so the broker's wire credential
 * fingerprint changes between the setup POST and the readback GET of the SAME persona jar. The setup binds on the
 * persona's session-jar lineage (fingerprint changes only after a host-observed `Set-Cookie`, no script-supplied
 * credential header), while a failed-create flash replay, a readback by another persona, and a caller-supplied
 * credential swap still reject; a credential mismatch is named in the hint instead of the generic 2xx-API advice.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { redirectCreatedSetupOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import {
  missingOwnerCanaryDiagnostic,
  type ProveCanaryMint,
} from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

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
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    assert.match(out.hint ?? '', /sent by persona org_b, not the setup owner org_a/)
    assert.doesNotMatch(out.hint ?? '', /2xx API\/REST\/AJAX/)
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
})
