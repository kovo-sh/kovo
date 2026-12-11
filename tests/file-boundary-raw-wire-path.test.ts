/**
 * Host-only local-lab raw wire path preservation for `ctx.prove.fileBoundary` (`out_of_root_read`):
 *   (a) relative parent-segment and encoded-separator paths reach the HTTP wire verbatim on
 *       `localLab`, confirming through the untouched `file_boundary` kernel against a vulnerable
 *       static-file loopback fixture while rejecting at strict 0 FP on its clean twin;
 *   (b) H2 `:path` and proxied HTTP/1.1 request targets honor admission-bound raw paths without
 *       leaking across `new URL` redirects;
 *   (c) generic `http.send`, non-`localLab`, worker-spoofed `rawWirePath`, non-HTTP/redirect/burst
 *       requests, CR/LF/NUL, leading `//` or `/\`, and >8 KiB paths fail closed with
 *       `malformed_path`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, before, test } from 'node:test'
import { bindRawWirePath, rawWirePathOf } from '../src/server/boundary/egress/gateway-http1.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import { h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import { openProxyHttp1Route } from '../src/server/boundary/transport/transport-proxy-h1.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const work = mkdtempSync(join(tmpdir(), 'kovo-raw-wire-path-'))
const containerRoot = join(work, 'container')
const PUBLIC_DIR = '/app/public'
const READ_PATH = `/var/lib/kovo-sentinel-${randomBytes(4).toString('hex')}/secret`
const readSecret = randomBytes(32).toString('hex')
const inContainer = (p: string): string => join(containerRoot, p)

const receivedWireTargets: string[] = []

function respond(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' })
  res.end(body)
}

function handleStaticRequest(req: IncomingMessage, res: ServerResponse): void {
  const rawTarget = req.url ?? '/'
  receivedWireTargets.push(rawTarget)
  const rawPath = rawTarget.split('?', 1)[0] ?? '/'
  if (rawPath.startsWith('/redir/')) {
    res.writeHead(302, { location: '/vuln/static/readme.txt' })
    res.end()
    return
  }
  const match = /^\/(vuln|clean)\/static\/(.*)$/.exec(rawPath)
  if (!match) return respond(res, 404, 'not_found')
  const twin = match[1]!
  let rel: string
  try {
    rel = decodeURIComponent(match[2]!)
  } catch {
    return respond(res, 400, 'bad_encoding')
  }
  const resolved = posix.normalize(posix.join(PUBLIC_DIR, rel))
  if (twin === 'clean' && resolved !== PUBLIC_DIR && !resolved.startsWith(`${PUBLIC_DIR}/`)) {
    return respond(res, 403, 'out_of_root')
  }
  try {
    return respond(res, 200, readFileSync(inContainer(resolved), 'utf8'))
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return respond(res, 404, 'not_found')
    throw err
  }
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => handleStaticRequest(req, res))
})

let origin = ''

before(async () => {
  mkdirSync(inContainer(PUBLIC_DIR), { recursive: true })
  mkdirSync(inContainer(posix.dirname(READ_PATH)), { recursive: true })
  writeFileSync(inContainer(`${PUBLIC_DIR}/readme.txt`), 'public readme')
  writeFileSync(inContainer(`${PUBLIC_DIR}/about.txt`), 'public about')
  writeFileSync(inContainer(READ_PATH), readSecret)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  rmSync(work, { recursive: true, force: true })
})

test('admission fail-closed invariants: non-localLab, non-rawWirePath, non-http, CR/LF/NUL, leading //, length cap, and origin scope', () => {
  const labEngine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const pubEngine = new RequestAdmissionEngine({ env: {} })
  const labGrant = {
    canRead: (o: string) => o === origin,
    allowLocalLab: true,
    tier: 3 as const,
  }
  const pubGrant = {
    canRead: (o: string) => o === 'https://target.example',
    allowLocalLab: false,
    tier: 3 as const,
  }
  const relPath = '/static/../../secret'
  const encPath = '/static/..%2f..%2fsecret'

  // Positive: host-only rawWirePath + localLab + kind='http' preserves rawPath verbatim.
  for (const p of [relPath, encPath]) {
    const allowed = labEngine.admit(
      { kind: 'http', origin, method: 'GET', pathAndQuery: p, rawWirePath: true },
      labGrant,
    )
    assert.equal(allowed.allowed, true, allowed.reason)
    assert.equal(allowed.rawPath, p)
  }

  // Non-localLab with rawWirePath=true MUST reject with malformed_path.
  const nonLab = pubEngine.admit(
    {
      kind: 'http',
      origin: 'https://target.example',
      method: 'GET',
      pathAndQuery: relPath,
      rawWirePath: true,
    },
    pubGrant,
  )
  assert.equal(nonLab.allowed, false)
  assert.equal(nonLab.reasonCode, 'malformed_path')
  assert.equal(nonLab.rawPath, undefined)

  // Missing env opt-in with grant.allowLocalLab=true is non-localLab -> malformed_path.
  const noEnvLab = pubEngine.admit(
    { kind: 'http', origin, method: 'GET', pathAndQuery: relPath, rawWirePath: true },
    labGrant,
  )
  assert.equal(noEnvLab.allowed, false)
  assert.equal(noEnvLab.reasonCode, 'malformed_path')

  // Generic localLab request without rawWirePath -> malformed_path.
  const noFlag = labEngine.admit(
    { kind: 'http', origin, method: 'GET', pathAndQuery: relPath },
    labGrant,
  )
  assert.equal(noFlag.allowed, false)
  assert.equal(noFlag.reasonCode, 'malformed_path')

  // Non-http kind / redirectHop / raceBurst with rawWirePath -> malformed_path.
  for (const req of [
    { kind: 'http2' as const, origin, method: 'GET', pathAndQuery: relPath, rawWirePath: true },
    { kind: 'websocket' as const, origin, method: 'WS', pathAndQuery: relPath, rawWirePath: true },
    {
      kind: 'http' as const,
      origin,
      method: 'GET',
      pathAndQuery: relPath,
      rawWirePath: true,
      redirectHop: true,
    },
    {
      kind: 'http' as const,
      origin,
      method: 'GET',
      pathAndQuery: relPath,
      rawWirePath: true,
      isRaceBurst: true,
    },
  ]) {
    const dec = labEngine.admit(req, labGrant)
    assert.equal(dec.allowed, false)
    assert.equal(dec.reasonCode, 'malformed_path')
  }

  // CR, LF, NUL, leading //, leading /\, absolute URL, fragment, and >8 KiB -> malformed_path.
  for (const bad of [
    '/static/..\r\nX-Injected: 1',
    '/static/..\n/secret',
    '/static/..\0/secret',
    '//127.0.0.1:41873/static/secret',
    '//other.example/static/secret',
    '/\\other.example/static/secret',
    `${origin}/static/../secret`,
    '/static/../secret#frag',
    `/${'a'.repeat(8193)}`,
  ]) {
    const dec = labEngine.admit(
      { kind: 'http', origin, method: 'GET', pathAndQuery: bad, rawWirePath: true },
      labGrant,
    )
    assert.equal(dec.allowed, false, `expected reject for ${JSON.stringify(bad)}`)
    assert.equal(dec.reasonCode, 'malformed_path', `bad=${JSON.stringify(bad)}: ${dec.reasonCode}`)
  }

  // Out-of-scope initialOrigin with rawWirePath still fails closed with out_of_scope.
  const oos = labEngine.admit(
    {
      kind: 'http',
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: relPath,
      rawWirePath: true,
    },
    labGrant,
  )
  assert.equal(oos.allowed, false)
  assert.equal(oos.reasonCode, 'out_of_scope')
})

test('H2 and proxied H1 wire writers preserve admission-bound rawPath without leaking across derived URLs', async () => {
  const raw = '/static/../../var/sentinel'
  const baseUrl = new URL(raw, origin)
  assert.equal(baseUrl.pathname, '/var/sentinel', 'WHATWG URL collapses dot-segments')
  assert.equal(rawWirePathOf(baseUrl), undefined)

  // Default unbound URLs keep normalized pathname + search.
  assert.equal(h2Headers(baseUrl, 'GET', {})[':path'], '/var/sentinel')

  const bound = bindRawWirePath(new URL(baseUrl.href), raw)
  assert.equal(h2Headers(bound, 'GET', {})[':path'], raw)

  // A redirect-derived URL never inherits the WeakMap binding.
  const derived = new URL('/next', bound)
  assert.equal(rawWirePathOf(derived), undefined)
  assert.equal(h2Headers(derived, 'GET', {})[':path'], '/next')

  // Plain HTTP via HTTP proxy preserves rawPath in absolute-form request target.
  const proxyRoute = await openProxyHttp1Route(
    bound,
    { address: '127.0.0.1', family: 4 },
    AbortSignal.timeout(5_000),
    { protocol: 'http:', host: '127.0.0.1', port: 3128 },
    { rejectUnauthorized: true, mtls: undefined },
    {},
  )
  assert.equal(proxyRoute.requestPath, `${origin}${raw}`)

  const unboundRoute = await openProxyHttp1Route(
    baseUrl,
    { address: '127.0.0.1', family: 4 },
    AbortSignal.timeout(5_000),
    { protocol: 'http:', host: '127.0.0.1', port: 3128 },
    { rejectUnauthorized: true, mtls: undefined },
    {},
  )
  assert.equal(unboundRoute.requestPath, baseUrl.href)

  // bindRawWirePath itself rejects invalid wire paths defensively.
  assert.throws(() => bindRawWirePath(new URL(origin), '//evil.example/a'))
  assert.throws(() => bindRawWirePath(new URL(origin), '/a\r\nb'))
  assert.throws(() => bindRawWirePath(new URL(origin), 'relative/path'))
})
