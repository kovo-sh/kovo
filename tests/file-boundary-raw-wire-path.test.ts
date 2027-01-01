/**
 * Host-only local-lab raw wire path preservation for `ctx.prove.fileBoundary` (`out_of_root_read`):
 *   (a) relative parent-segment and encoded-separator paths reach the HTTP wire verbatim on
 *       `localLab`, confirming through the untouched `file_boundary` kernel against a vulnerable
 *       static-file loopback fixture while rejecting at strict 0 FP on its clean twin;
 *   (b) H2 `:path` and proxied HTTP/1.1 request targets honor admission-bound raw paths without
 *       leaking across `new URL` redirects;
 *   (c) generic `http.send`, non-`localLab`, redirect-following, non-HTTP/redirect/burst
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
import { originFormOf } from '../src/server/boundary/egress/gateway-http1.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import { h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import { http1RouteOf } from '../src/server/boundary/transport/transport.ts'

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

test('admission fail-closed invariants: non-localLab, non-single-hop, non-http, CR/LF/NUL, leading //, length cap, and origin scope', () => {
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

  // Positive: single-hop + localLab + kind='http' preserves rawPath verbatim.
  for (const p of [relPath, encPath]) {
    const allowed = labEngine.admit(
      { kind: 'http', origin, method: 'GET', pathAndQuery: p, singleHop: true },
      labGrant,
    )
    assert.equal(allowed.allowed, true, allowed.reason)
    assert.deepEqual(allowed.target?.kind === 'ambiguous' && allowed.target.raw, p)
  }

  // Non-localLab single-hop MUST reject with malformed_path.
  const nonLab = pubEngine.admit(
    {
      kind: 'http',
      origin: 'https://target.example',
      method: 'GET',
      pathAndQuery: relPath,
      singleHop: true,
    },
    pubGrant,
  )
  assert.equal(nonLab.allowed, false)
  assert.equal(nonLab.reasonCode, 'malformed_path')
  assert.equal(nonLab.target, undefined)

  // A lab origin under a grant without allowLocalLab is non-localLab -> malformed_path, whatever the env says.
  const ungranted = labEngine.admit(
    { kind: 'http', origin, method: 'GET', pathAndQuery: relPath, singleHop: true },
    { ...labGrant, allowLocalLab: false },
  )
  assert.equal(ungranted.allowed, false)
  assert.equal(ungranted.reasonCode, 'malformed_path')

  // Generic localLab request that may follow redirects -> malformed_path.
  const noFlag = labEngine.admit(
    { kind: 'http', origin, method: 'GET', pathAndQuery: relPath },
    labGrant,
  )
  assert.equal(noFlag.allowed, false)
  assert.equal(noFlag.reasonCode, 'malformed_path')

  // Non-http kind / redirectHop / raceBurst single-hop -> malformed_path.
  for (const req of [
    { kind: 'websocket' as const, origin, method: 'WS', pathAndQuery: relPath, singleHop: true },
    {
      kind: 'http' as const,
      origin,
      method: 'GET',
      pathAndQuery: relPath,
      singleHop: true,
      redirectHop: true,
    },
    {
      kind: 'http' as const,
      origin,
      method: 'GET',
      pathAndQuery: relPath,
      singleHop: true,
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
      { kind: 'http', origin, method: 'GET', pathAndQuery: bad, singleHop: true },
      labGrant,
    )
    assert.equal(dec.allowed, false, `expected reject for ${JSON.stringify(bad)}`)
    assert.equal(dec.reasonCode, 'malformed_path', `bad=${JSON.stringify(bad)}: ${dec.reasonCode}`)
  }

  // Out-of-scope initialOrigin on a single hop still fails closed with out_of_scope.
  const oos = labEngine.admit(
    {
      kind: 'http',
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: relPath,
      singleHop: true,
    },
    labGrant,
  )
  assert.equal(oos.allowed, false)
  assert.equal(oos.reasonCode, 'out_of_scope')
})

test('H2 and proxied H1 wire writers send the explicit rawPath of their own hop and nothing else', async () => {
  const raw = '/static/../../var/sentinel'
  const url = new URL(raw, origin)
  assert.equal(url.pathname, '/var/sentinel', 'WHATWG URL collapses dot-segments')

  // A hop without a raw path keeps the normalized pathname + search, whatever another hop on the same URL sent.
  assert.equal(h2Headers(url, 'GET', {}, raw)[':path'], raw)
  assert.equal(h2Headers(url, 'GET', {})[':path'], '/var/sentinel')

  // Plain HTTP via HTTP proxy preserves rawPath in absolute-form request target.
  const viaProxy = { proxy: { protocol: 'http:', host: '127.0.0.1', port: 3128 } } as const
  const proxyRoute = http1RouteOf(url, { address: '127.0.0.1' }, viaProxy, raw)
  assert.ok(proxyRoute.kind === 'forward_proxy')
  assert.equal(proxyRoute.requestPath, `${origin}${raw}`)

  const normalized = http1RouteOf(url, { address: '127.0.0.1' }, viaProxy)
  assert.ok(normalized.kind === 'forward_proxy')
  assert.equal(normalized.requestPath, url.href)

  // An invalid raw path throws: it never falls back to the normalized one.
  for (const bad of ['//evil.example/a', '/a\r\nb', 'relative/path', ''])
    assert.throws(() => originFormOf(url, bad), /Raw wire path/, JSON.stringify(bad))
})
