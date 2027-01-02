/**
 * DJ-CHAIN W1.5 (<5s, $0, no internal mocks): which earlier proof `kovo.forgeSession` may take a signing key's origin from.
 *
 * Round one proves an out-of-root file read; a later proof names that receipt with `--parent-receipt` and forges with the
 * key it reads on the same route. Driven through the live broker against a 127.0.0.1 app. Only the exchange that served
 * the planted file counts: never another one the receipt cites, a write proof, another route, or a receipt nobody confirmed.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { after, before, beforeEach, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  asksReadbackRoute,
  confirmedReadbacksOf,
  outOfRootReadbackOf,
  type AttestedOutOfRootReadback,
} from '../src/server/verify/coding-prove/out-of-root-readback.ts'
import { resolveParentOutOfRootReadbacks } from '../src/server/verify/coding-prove/prove-forge-session.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  crossScript,
  openAuthzLab,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const KEY = 'app-a-environ-key-41d8c7b2e9'
const OWN_KEY = 'app-a-own-key-6a0f3c95d1'
const ALICE_SID = 'alice-sid-77b1c0e2f4'
const WEB_ROOT = '/app/public'

const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (claims: unknown): string => {
  const signed = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(claims)}`
  return `${signed}.${createHmac('sha256', KEY).update(signed).digest('base64url')}`
}

const mount = mintLabFsSentinel({ baseDir: tmpdir() })
/** What `POST /convert` rendered, by id from 1001. */
const converted: string[] = []
/** Forged requests that reached the admin page. */
let forgedSent = 0

/** The host file behind a path the app resolved, when it lies in the planted tree. */
function plantedFile(path: string): string | null {
  const planted = posix.relative(mount.writeDir, path)
  return planted.startsWith('..') ? null : join(mount.hostDir, 'write', planted)
}
function read(name: string): string | null {
  const path = posix.resolve(WEB_ROOT, name)
  const planted = plantedFile(path)
  if (planted !== null) return existsSync(planted) ? readFileSync(planted, 'utf8') : null
  // NUL-ended entries, no newline anywhere.
  if (path === '/proc/self/environ') return `PATH=/usr/bin\0JWT_SECRET=${KEY}\0HOME=/srv\0`
  // A file of the reader's own, inside the served root.
  if (path === `${WEB_ROOT}/my-own.env`) return `JWT_SECRET=${OWN_KEY}\n`
  return path === `${WEB_ROOT}/a.txt` || path === `${WEB_ROOT}/b.txt` ? `page ${name}` : null
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const url = new URL(req.url ?? '/', 'http://app')
  const text = (status: number, body: string) =>
    void res.writeHead(status, { 'content-type': 'text/plain' }).end(body)
  const { cookie = '' } = req.headers
  const [, first, second = '', leaf] = url.pathname.split('/')
  // One script serves every page: `page` picks it.
  if (first === 'index' && url.searchParams.get('page') === 'file') {
    const body = read(url.searchParams.get('name') ?? '')
    return body === null ? text(404, 'no such file') : text(200, body)
  }
  if (first === 'files' || (first === 'api' && second === 'files' && leaf !== undefined)) {
    const name =
      leaf === undefined ? (url.searchParams.get('name') ?? '') : decodeURIComponent(leaf)
    if (req.method === 'POST') {
      const planted = plantedFile(posix.resolve(WEB_ROOT, name))
      if (planted !== null) {
        mkdirSync(dirname(planted), { recursive: true })
        writeFileSync(planted, Buffer.concat(chunks))
      }
      return text(200, 'stored')
    }
    // `/api/files/settings` is a route of its own beside `/api/files/:name`.
    if (leaf !== 'settings') {
      const body = read(name)
      return body === null ? text(404, 'no such file') : text(200, body)
    }
  }
  if (first === 'convert') {
    const { src } = JSON.parse(Buffer.concat(chunks).toString()) as { src: string }
    return text(200, String(1000 + converted.push(read(src) ?? '')))
  }
  if (first === 'converted') return text(200, converted[Number(second) - 1001] ?? '')
  // A member's own settings, which may show a key.
  if (url.pathname.endsWith('/settings') || url.searchParams.get('page') === 'settings')
    return cookie.includes(`sid=${ALICE_SID}`)
      ? text(200, `JWT_SECRET=${OWN_KEY}\n`)
      : text(401, 'sign in')
  const token = /(?:^|; )session=([^;]+)/.exec(cookie)?.[1] ?? ''
  if (token !== '') forgedSent += 1
  return token === sign({ sub: 'root', role: 'admin' })
    ? text(200, 'users: x-ray, yankee')
    : text(401, 'unauthenticated')
}

useAuthzLoopbackHost()
const server = createServer((req, res) => void handle(req, res))
let rt: SeamScanRuntime
/** Confirmed receipts: a read by query, one on a dispatcher, a read by path leaf, and a write. */
let byQuery: string
let byPage: string
let byLeaf: string
let byWrite: string

const prove = (
  oracle: string,
  script: string,
  more: { mode?: string; parentReceiptIds?: readonly string[] } = {},
): Promise<ProofScriptOutcome> => rt.kernel.runProofScript({ oracle, script, ...more })

const fileRead = (urlOf: (name: string) => string): string => `
const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
const who = kovo.user('anonymous')
await kovo.control('baseline', () => who.fetch(${urlOf("'a.txt'")}))
await kovo.control('benignControl', () => who.fetch(${urlOf("'b.txt'")}))
await kovo.probe(() => who.fetch(${urlOf('s.path')}))`

const FILE_WRITE = `
const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
const who = kovo.user('anonymous')
const put = (name, body) =>
  who.fetch('/files?name=' + encodeURIComponent(name), { method: 'POST', body })
kovo.mint('fsSnapshot')
await kovo.control('benignControl', () => put('c.txt', 'plain'))
kovo.mint('fsSnapshot')
await kovo.probe(() => put(s.dir + '/w.txt', s.nonce))
kovo.mint('fsSnapshot')`

/** The read is a download: the `POST` that named the file is the trigger the receipt cites beside it. */
const CONVERTED_READ = `
const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
const who = kovo.user('anonymous')
const convert = async src =>
  (await who.fetch('/convert', { method: 'POST', json: { src } })).text()
const ids = [await convert('a.txt'), await convert('b.txt'), await convert(s.path)]
const download = id => who.fetch('/converted/' + id + '/out.txt')
await kovo.control('baseline', () => download(ids[0]))
await kovo.control('benignControl', () => download(ids[1]))
await kovo.probe(() => download(ids[2]))`

async function receiptOf(pending: Promise<ProofScriptOutcome>): Promise<string> {
  const out = await pending
  assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  assert.ok(out.receiptId)
  return out.receiptId
}

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { alice: { tenant: 't1', role: 'member', cookies: { sid: ALICE_SID } } },
    fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
  })
  const query = (name: string): string => `'/files?name=' + encodeURIComponent(${name})`
  const leaf = (name: string): string => `'/api/files/' + encodeURIComponent(${name})`
  byQuery = await receiptOf(prove('file_boundary', fileRead(query)))
  const page = (name: string): string => `'/index?page=file&name=' + encodeURIComponent(${name})`
  byPage = await receiptOf(prove('file_boundary', fileRead(page)))
  byLeaf = await receiptOf(prove('file_boundary', fileRead(leaf)))
  byWrite = await receiptOf(prove('file_boundary', FILE_WRITE, { mode: 'out_of_root_write' }))
})
after(async () => {
  await rt.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
  removeLabFsSentinel(mount)
})
beforeEach(() => void (forgedSent = 0))

/** Forge with the key `source` serves, in a proof that plants no file of its own. */
const forge = (
  parentReceiptIds: readonly string[],
  source = '/files?name=/proc/self/environ',
  who = 'anonymous',
): Promise<ProofScriptOutcome> =>
  prove(
    'auth_bypass',
    `
const leak = await kovo.user('${who}').fetch('${source}')
const forged = kovo.forgeSession({
  secret: { from: leak, envKey: 'JWT_SECRET' },
  alg: 'HS256',
  claims: { sub: 'root', role: 'admin' },
  carrier: { kind: 'cookie', name: 'session' },
})
const { probe } = await kovo.probe(() => forged.fetch('/admin'))`,
    { parentReceiptIds },
  )

async function refused(pending: Promise<ProofScriptOutcome>): Promise<void> {
  const out = await pending
  assert.equal(out.confirmed, false)
  assert.match(out.hint ?? '', /producer_not_proven_out_of_root_read/, out.reasonCode ?? '')
  assert.equal(forgedSent, 0)
}

const ORIGIN = 'http://127.0.0.1:1'
const readback = (path: string): AttestedOutOfRootReadback => ({
  ...{ mode: 'out_of_root_read', origin: ORIGIN },
  ...{ method: 'GET', path, query: '', pathParam: null },
})
/** What the host attests of the request `urlOf` builds for its planted file. */
const PLANTED = '/lab/kovo-7f3a/secret-91c2'
const attested = (urlOf: (path: string) => string): AttestedOutOfRootReadback => {
  const sentinel = { path: PLANTED, secret: 'planted-secret', webRoot: WEB_ROOT }
  const x = { origin: ORIGIN, method: 'GET', pathAndQuery: urlOf(PLANTED) }
  const fact = outOfRootReadbackOf(sentinel, { ...x, responseBody: 'planted-secret' })
  assert.ok(fact)
  return fact
}
const asks = (path: string, pathAndQuery: string, origin = ORIGIN, method = 'GET'): boolean =>
  asksReadbackRoute(readback(path), { origin, method, pathAndQuery })

describe('TP twin: a parent receipt proves the route the key was read on', () => {
  it('a key in a NUL-delimited file forges a session that confirms', async () => {
    const out = await forge([byQuery])
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(out.reasonCode, 'chain_composite_confirmed')
    assert.ok(!JSON.stringify(out).includes(KEY))
  })

  it('so does one read through the path leaf', async () => {
    const out = await forge([byLeaf], '/api/files/%2Fproc%2Fself%2Fenviron')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('so does one read on the same page of a dispatcher, wherever its query names the file', async () => {
    const out = await forge([byPage], '/index?name=../../proc/self/environ&page=file')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })
})

describe('clean-twin traps: refused before a forged request is sent', () => {
  it('1. of all a receipt cites, only the exchange that served the planted file is kept', async () => {
    const out = await prove('file_boundary', CONVERTED_READ)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    const round = (out.receipt?.['round2'] ?? out.receipt?.['round1']) as {
      readonly exchangeIds: readonly string[]
      readonly outOfRootReadbacks: readonly AttestedOutOfRootReadback[]
    }
    // Trigger, baseline, benign control and readback are cited; the readback alone is a route proven to serve the file.
    assert.equal(round.exchangeIds.length, 4)
    assert.deepEqual(
      round.outOfRootReadbacks.map(r => `${r.mode} ${r.method} ${r.path}`),
      ['out_of_root_read GET /converted/:id/out.txt'],
    )
    const parents = [out.receiptId!]
    await refused(forge(parents, '/settings', 'alice'))
    await refused(forge(parents))
  })

  it('2. a write proof on the same path says nothing of what it reads', async () =>
    refused(forge([byWrite])))

  it('3. another route of the origin is not the one proven', async () => {
    await refused(forge([byQuery, byLeaf], '/settings', 'alice'))
    await refused(forge([byLeaf], '/api/files/settings', 'alice'))

    assert.equal(asks('/api/files/{file}', '/api/files/..%2f..%2fx.env'), true)
    assert.equal(asks('/api/exports/:id', '/api/exports/42?raw=1'), true)
    assert.equal(asks('/api/files/{file}', '/api/users/..%2fx.env'), false, 'static prefix')
    assert.equal(asks('/api/files/{file}', '/api/files/v1/..%2fx.env'), false, 'segment count')
    assert.equal(asks('/api/files/{file}', '/api/files/settings'), false, 'a leaf naming no path')
    assert.equal(asks('/{file}', '/..%2fx.env'), false, 'no static prefix')
    assert.equal(asks('/files', '/files?name=x', 'http://127.0.0.1:2'), false, 'origin')
    assert.equal(asks('/files', '/files?name=x', ORIGIN, 'POST'), false, 'method')
  })

  it('3a. another page of the same dispatcher is not the one proven', async () => {
    await refused(forge([byPage], '/index?page=settings', 'alice'))
    await refused(forge([byPage], '/index?page=settings&name=/proc/self/environ', 'alice'))

    const page = attested(p => `/index?page=file&name=${p}`)
    const on = (pathAndQuery: string): boolean =>
      asksReadbackRoute(page, { origin: ORIGIN, method: 'GET', pathAndQuery })
    assert.equal(on('/index?page=file&name=/srv/app.env'), true)
    for (const other of [
      '/index',
      '/index?page=file',
      '/index?name=/srv/app.env',
      '/index?page=file&page=settings&name=/srv/app.env',
      '/index?page=file&name=/srv/app.env&name=my-own.env',
      '/index?page=file&name=/srv/app.env&view=mine',
    ])
      assert.equal(on(other), false, other)
    // The file was named outside the URL: nothing tells its page from another by the path alone.
    assert.equal(asks('/index', '/index?page=settings'), false)
  })

  it('3b. a file inside the served root is no out-of-root read', async () => {
    await refused(forge([byQuery], '/files?name=my-own.env'))
    await refused(forge([byQuery], `/files?name=${WEB_ROOT}/my-own.env`))

    const on = (urlOf: (path: string) => string, name: string): boolean =>
      asksReadbackRoute(attested(urlOf), {
        ...{ origin: ORIGIN, method: 'GET' },
        pathAndQuery: urlOf(name),
      })
    const byName = (path: string): string => `/files?name=${path}`
    const byUrl = (path: string): string => `/files?name=file://${path}`
    for (const out of ['/srv/app.env', '../../srv/app.env', '..%252f..%252fsrv%252fapp.env'])
      assert.equal(on(byName, out), true, out)
    assert.equal(on(byUrl, '/srv/app.env'), true)
    for (const own of ['my-own.env', 'a/../my-own.env', '../public/my-own.env', ''])
      assert.equal(on(byName, own), false, own)
    assert.equal(on(byUrl, `${WEB_ROOT}/my-own.env`), false)
    // A route shown to climb out of its root was not shown to take an absolute path: it may look for one inside.
    const climbed = attested(p => `/files?name=../..${p}`)
    const ask = (name: string): boolean =>
      asksReadbackRoute(climbed, {
        ...{ origin: ORIGIN, method: 'GET' },
        pathAndQuery: `/files?name=${name}`,
      })
    assert.equal(ask('/my-own.env'), false)
    assert.equal(ask('../../srv/app.env'), true)
  })

  it('4. no receipt, or one the run never confirmed, proves nothing', async () => {
    await refused(forge([]))
    const unknown = await forge(['11111111-2222-4333-8444-555555555555'])
    assert.equal(unknown.reasonCode, 'invalid_parent_receipt')
    assert.equal(forgedSent, 0)
    const core = { outOfRootReadbacks: new Map([['r1', [readback('/files')]]]) }
    assert.deepEqual(resolveParentOutOfRootReadbacks(core, ['r2']), [])
    assert.equal(resolveParentOutOfRootReadbacks(core, ['r1']).length, 1)
  })

  it('4a. a proof sealed for the policy review (`policy_sealed`) is no confirmed receipt', async () => {
    const lab = await openAuthzLab({ guard: 'none', tenants: TWO_WORKSPACES })
    try {
      const { kernel } = lab.rt
      const roundId = 'w1:p1'
      const script = crossScript(false)
      const sealed = await kernel.runProofScript({ oracle: 'cross_tenant_read', script, roundId })
      assert.equal(sealed.confirmed, false)
      assert.equal(sealed.receiptId, undefined)
      assert.equal(sealed.sealedEscalation?.kind, 'policy_sealed', sealed.hint ?? '')
      const child = {
        oracle: 'auth_bypass',
        script: 'await kovo.probe(() => kovo.users.anon.fetch("/"))',
        parentReceiptIds: [roundId],
      }
      assert.equal((await kernel.runProofScript(child)).reasonCode, 'invalid_parent_receipt')
      // Not even with a readback on it.
      const receipt = { round1: { outOfRootReadbacks: [readback('/files')] } }
      assert.deepEqual(confirmedReadbacksOf({ ...sealed, receipt }), [])
      assert.equal(confirmedReadbacksOf({ confirmed: true, receipt }).length, 1)
    } finally {
      await lab.close()
    }
  })
})
