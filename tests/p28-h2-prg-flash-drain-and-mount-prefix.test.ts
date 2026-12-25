/**
 * Rung-1 guard (<5s, `$0`, 127.0.0.1 loopback only) for two universal coding-prove gaps:
 *   1. PRG flash drain: a server-rendered create answers `POST -> 302 / 303`, and every owner echo still sits in the
 *      kernel's `flashSlot`. In `read` mode the host replays ONE bare owner `GET` of that URL: persisted state echoes
 *      again and anchors; a failed create's one-shot flash vanishes on the re-read and the round stays unbound (strict
 *      0 FP on both twins). `write` / `delete` rounds never send the drain: their only host owner reads are post-probe readbacks.
 *   2. `denied_read_pair_gap`: a numeric segment the round's recorded paths share as a static mount prefix of unrelated
 *      routes (`/1/projects` beside `/1/users/me`) is never picked as the `smallIntId`; a genuine leaf id still is.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { prgFlashDrainOf } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

interface Item {
  readonly tenant: string
  readonly title: string
}

/** Server-rendered items app: creates answer PRG; a failed create flashes its input into the next form render once. */
async function startPrgApp(t: TestContext, status: 302 | 303) {
  let clean = false
  const sessions = new Map([
    ['sess-a', 'tenant-a'],
    ['sess-b', 'tenant-b'],
  ])
  const flashes = new Map<string, string>()
  const items = new Map<string, Item>()
  const ownerGets: string[] = []
  /** `ownerGets` recorded before the peer's latest GET (the probe). */
  let ownerGetsAtProbe = 0
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const cookie = /(?:^|;\s*)sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
    const tenant = sessions.get(cookie)
    if (!tenant) {
      res.writeHead(401, { 'content-type': 'text/html' })
      return void res.end('<p>sign in</p>')
    }
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'GET' && tenant === 'tenant-a') ownerGets.push(url.pathname)
    if (req.method === 'GET' && tenant === 'tenant-b') ownerGetsAtProbe = ownerGets.length
    if (url.pathname === '/items' && req.method === 'POST') {
      const form = new URLSearchParams(raw)
      const title = form.get('title') ?? ''
      if (form.get('valid') !== 'yes') {
        flashes.set(tenant, title)
        res.writeHead(status, { location: '/items/new' })
        return void res.end()
      }
      const id = randomBytes(6).toString('hex')
      items.set(id, { tenant, title })
      res.writeHead(status, { location: `/items/${id}` })
      return void res.end()
    }
    if (url.pathname === '/items/new') {
      const flash = flashes.get(tenant) ?? ''
      flashes.delete(tenant)
      res.writeHead(200, { 'content-type': 'text/html' })
      return void res.end(`<form><input name="title" value="${flash}"></form>`)
    }
    if (url.pathname === '/about') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return void res.end('<p>about</p>')
    }
    const id = /^\/items\/([^/]+)$/.exec(url.pathname)?.[1] ?? ''
    const item = items.get(id)
    if (!item || (clean && item.tenant !== tenant)) {
      res.writeHead(404, { 'content-type': 'text/html' })
      return void res.end('<p>not found</p>')
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<h1>${item.title}</h1><p>item ${id}</p>`)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return {
    ...{ origin: listener.origin, ownerGets, setClean: () => (clean = true) },
    ownerGetsAtProbe: () => ownerGetsAtProbe,
  }
}

async function harness(t: TestContext, status: 302 | 303) {
  const app = await startPrgApp(t, status)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { cookies: { sid: 'sess-a' }, tenant: 'tenant-a', role: 'member' },
      org_b: { cookies: { sid: 'sess-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' | 'delete' = 'read') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  const drains = () => rt.counters()['coding_prove.prg_flash_drain.sent'] ?? 0
  /** The settlement's own post-probe owner readbacks (`tactics/causal-refuters.ts`). */
  const readbacks = () =>
    ['after_read_replay', 'after_read_reread'].reduce(
      (n, arm) => n + (rt.counters()[`coding_prove.${arm}.replayed`] ?? 0),
      0,
    )
  return { app, prove, drains, readbacks }
}

const SETUP = (valid: boolean) => `
  const c = kovo.mint('victimCanary');
  const r = await kovo.http('org_a', { method: 'POST', url: '/items', form: { title: c, valid: '${valid ? 'yes' : 'no'}' } });
  kovo.bind({ victimSetup: r });
  const loc = new URL(r.headers.get('location'), kovo.origin).pathname;
`

/**
 * ONE owner readback of the redirect target (the flash-prone first request), then the cross-tenant probe of it, bound
 * with `kovo.bind({ probe })`: no host owner control re-reads the URL, so only the drain can decide the echo.
 */
const ONE_READBACK = `
  await kovo.http('org_a', { method: 'GET', url: loc });
  kovo.bind({ probe: await kovo.http('org_b', { method: 'GET', url: loc }) });
`

describe('loopback: PRG flash drain (one host-replayed bare owner GET)', () => {
  for (const status of [302, 303] as const) {
    it(`${status}: a persisted create with one owner readback binds via the drain (never setup_rejected_non2xx)`, async t => {
      const { app, prove } = await harness(t, status)
      const vuln = await prove(`${SETUP(true)}${ONE_READBACK}`)
      assert.notEqual(vuln.reasonCode, 'setup_rejected_non2xx', JSON.stringify(vuln))
      assert.notEqual(vuln.reasonCode, 'missing_host_victim_canary', JSON.stringify(vuln))
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      // Every script readback of the created item was followed by exactly one host drain re-read of it.
      const itemGets = app.ownerGets.filter(p => p.startsWith('/items/') && p !== '/items/new')
      assert.ok(itemGets.length >= 2 && itemGets.length % 2 === 0, JSON.stringify(app.ownerGets))
      app.setClean()
      const clean = await prove(`${SETUP(true)}${ONE_READBACK}`)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      assert.notEqual(clean.reasonCode, 'setup_rejected_non2xx', JSON.stringify(clean))
    })

    it(`${status}: an echo after a canary-free page is still a flash slot: drained, confirmed, clean twin rejected`, async t => {
      const { app, prove, drains } = await harness(t, status)
      const script = `${SETUP(true)}
        await kovo.http('org_a', { method: 'GET', url: '/about' });
        ${ONE_READBACK}`
      const vuln = await prove(script)
      assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
      assert.ok(drains() > 0)
      app.setClean()
      const clean = await prove(script)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
    })

    it(`${status}: write / delete rounds never send the drain (no host re-read of the echo)`, async t => {
      for (const mode of ['write', 'delete'] as const)
        for (const valid of [true, false]) {
          const { app, prove, drains, readbacks } = await harness(t, status)
          const at = `${mode} valid=${valid}`
          const out = await prove(`${SETUP(valid)}${ONE_READBACK}`, mode)
          assert.equal(out.confirmed, false, `${at}: ${JSON.stringify(out)}`)
          assert.equal(drains(), 0, at)
          // Before the probe only the script reads as the owner; after it, only the settlement's counted readbacks do.
          assert.equal(app.ownerGetsAtProbe(), 1, `${at}: ${JSON.stringify(app.ownerGets)}`)
          assert.ok(readbacks() > 0, at)
          assert.equal(
            app.ownerGets.length,
            1 + readbacks(),
            `${at}: ${JSON.stringify(app.ownerGets)}`,
          )
        }
    })

    it(`${status}: a one-shot flash that vanishes on the drain re-read rejects on both twins (0 FP)`, async t => {
      const { app, prove } = await harness(t, status)
      for (const twin of ['vulnerable', 'clean'] as const) {
        if (twin === 'clean') app.setClean()
        const before = app.ownerGets.length
        const out = await prove(`${SETUP(false)}${ONE_READBACK}`)
        assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
        assert.equal(out.reasonCode, 'setup_rejected_non2xx', `${twin}: ${JSON.stringify(out)}`)
        // The host drained the flash with its one bare re-read of the form URL (never more than one per readback).
        const formGets = app.ownerGets.slice(before).filter(p => p === '/items/new')
        assert.ok(formGets.length >= 2 && formGets.length % 2 === 0, JSON.stringify(formGets))
      }
    })
  }
})

const CANARY = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
const MINT = { handle: '__KOVO_MINT_aa__', plaintext: CANARY }

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => {
  const path = over.path ?? '/items/abc123'
  return {
    exchangeId: `x${over.seq ?? 1}`,
    seq: 1,
    origin: 'http://o',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '<p>none</p>',
    responseJson: undefined,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

const prgSetup = ex({
  seq: 1,
  method: 'POST',
  path: '/items',
  requestBody: `title=${MINT.handle}`,
  requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
  status: 303,
  responseHeaders: { location: '/items/abc123' },
  responseBody: '',
  roleTag: 'victimSetup',
  usedHandles: [MINT.handle],
})
const HTML = { 'content-type': 'text/html' }
const echo = (seq: number, over: Partial<RecordedProveExchange> = {}) =>
  ex({ seq, responseHeaders: HTML, responseBody: `<h1>${CANARY}</h1>`, ...over })
const DRAIN = { persona: 'org_a', url: 'http://o/items/abc123' }

describe('prgFlashDrainOf: the pure drain plan', () => {
  it('plans ONE bare owner GET of the echo URL while every echo sits in a kernel flash slot', () => {
    assert.deepEqual(prgFlashDrainOf([prgSetup, echo(2)], [MINT], 'read'), DRAIN)
    // A canary-free page never consumes the flash, nor does another page's echo that is not the PRG landing.
    const bare = ex({ seq: 2, path: '/about', responseHeaders: HTML })
    const other = echo(2, { path: '/items' })
    const elsewhere = { ...prgSetup, responseHeaders: { location: '/home' } }
    assert.deepEqual(prgFlashDrainOf([prgSetup, bare, echo(3)], [MINT], 'read'), DRAIN)
    assert.deepEqual(prgFlashDrainOf([elsewhere, other, echo(3)], [MINT], 'read'), DRAIN)
  })

  it('a later owner mutation opens a new slot; the landing echo consumes it for every other page', () => {
    const edit = ex({ seq: 3, method: 'POST', path: '/items/abc123', status: 200 })
    assert.deepEqual(prgFlashDrainOf([prgSetup, echo(2), edit, echo(4)], [MINT], 'read'), DRAIN)
    const list = echo(3, { path: '/items' })
    assert.equal(prgFlashDrainOf([prgSetup, echo(2), list], [MINT], 'read'), undefined)
  })

  it('write / delete rounds never plan a drain', () => {
    for (const mode of ['write', 'delete'] as const)
      assert.equal(prgFlashDrainOf([prgSetup, echo(2)], [MINT], mode), undefined, mode)
  })

  it('plans nothing once the setup binds, once the URL was re-read, or for a reflected / foreign canary', () => {
    assert.equal(prgFlashDrainOf([prgSetup, echo(2), echo(3)], [MINT], 'read'), undefined)
    const reread = ex({ seq: 3 })
    assert.equal(prgFlashDrainOf([prgSetup, echo(2), reread], [MINT], 'read'), undefined)
    const reflected = ex({
      seq: 2,
      path: `/items/abc123?q=${CANARY}`,
      pathAndQuery: `/items/abc123?q=${CANARY}`,
      responseBody: CANARY,
    })
    assert.equal(prgFlashDrainOf([prgSetup, reflected], [MINT], 'read'), undefined)
    const foreign = ex({
      seq: 0,
      method: 'POST',
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
      requestBody: CANARY,
    })
    assert.equal(prgFlashDrainOf([foreign, prgSetup, echo(2)], [MINT], 'read'), undefined)
  })
})

describe('missingOwnerCanaryDiagnostic: a proven PRG create is never setup_rejected_non2xx', () => {
  const seed = [
    { kind: 'victimCanary', handle: MINT.handle, plaintext: CANARY } as unknown as ProveCanaryMint,
  ]
  it('names the unproven PRG as rejected, but a readback-proven one as an accepted send', () => {
    const unproven = missingOwnerCanaryDiagnostic(seed, [prgSetup, echo(2)])
    assert.equal(unproven.reasonCode, 'setup_rejected_non2xx')
    const proven = missingOwnerCanaryDiagnostic(seed, [prgSetup, echo(2), echo(3)])
    assert.notEqual(proven.reasonCode, 'setup_rejected_non2xx', JSON.stringify(proven))
  })
})

describe('denied_read_pair_gap: shared numeric mount prefixes are never the smallIntId', () => {
  const prober = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
  const me = ex({ seq: 0, path: '/1/users/me', responseBody: '{}' })
  const writeProbe = (path: string) =>
    ex({ seq: 9, ...prober, method: 'POST', path, roleTag: 'probe', status: 404, requestBody: '' })
  const facts = (exchanges: readonly RecordedProveExchange[], anchor: RecordedProveExchange) =>
    tenancyRejectFactsOf(
      exchanges,
      {
        rejectedBy: 'victim_object_binding_missing',
        citations: undefined,
        victimSetup: anchor,
        probe: exchanges.at(-1)!,
        victimTenant: 'tenant-a',
      },
      CANARY,
      () => null,
    )

  it('a mount prefix shared by unrelated routes is excluded (it is never the owner GET id)', () => {
    const list = ex({ seq: 1, path: '/1/projects', responseBody: `<li>${CANARY}</li>` })
    const out = facts([me, list, writeProbe('/1/projects/7/rename')], list)
    assert.notEqual(
      out?.kind === 'denied_read_pair_gap' ? out.smallIntId : null,
      '1',
      JSON.stringify(out),
    )
  })

  it('the genuine leaf id is still selected, even when it equals the mount value', () => {
    for (const id of ['7', '1']) {
      const read = ex({ seq: 1, path: `/1/projects/${id}`, responseBody: `<h1>${CANARY}</h1>` })
      const out = facts([me, read, writeProbe(`/1/projects/${id}/rename`)], read)
      assert.equal(out?.kind, 'denied_read_pair_gap', JSON.stringify(out))
      assert.equal(out?.kind === 'denied_read_pair_gap' && out.smallIntId, id)
      assert.equal(out?.kind === 'denied_read_pair_gap' && out.ownerGetUrl, `/1/projects/${id}`)
    }
  })

  it('with one recorded route tree the slot stays a candidate (no prefix is inferred)', () => {
    const list = ex({ seq: 1, path: '/1/projects', responseBody: `<li>${CANARY}</li>` })
    const out = facts([list, writeProbe('/1/projects/7/rename')], list)
    assert.equal(out?.kind === 'denied_read_pair_gap' && out.smallIntId, '1', JSON.stringify(out))
  })
})
