/**
 * Boundary transport custody, over real loopback wires:
 *   - an ambiguous path (dot segment, encoded separator) reaches a local lab verbatim on a single hop, and is refused
 *     when any reading of it is denylisted, off the lab, or on a hop that follows redirects;
 *   - a secret in an uncompressed binary body is overwritten in place, host canaries kept; an archive stays scrubbed;
 *   - server-side code in an upload is admitted only beside this round's host-minted challenge, on an isolated lab proof hop;
 *   - a refused redirect settles the 3xx the target really sent.
 * Both proof paths run a vulnerable and a hardened build end to end through the real prove host, broker and kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix, resolve, sep } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { classifyRequestTarget } from '../src/server/boundary/transport/admitted-request-target.ts'
import { admitUploadBody } from '../src/server/boundary/transport/admitted-upload-body.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { projectResponseBodyCustody } from '../src/server/boundary/transport/broker-response-custody.ts'
import { BrokerApprovalRequired } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import { probeOriginLiveness } from '../src/server/discovery/providers/phase0/root-probe.ts'
import { redact } from '../src/server/redact.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { withEnv } from './helpers/with-env.ts'

const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-nk5-webroot-'))
writeFileSync(join(WEB_ROOT, 'index.txt'), 'welcome\n')
writeFileSync(join(WEB_ROOT, 'notes.txt'), 'in-root notes\n')

const received: string[] = []
/** Uploaded challenges the vulnerable build has run. */
let evaluated = 0
let origin = ''
let rt: SeamScanRuntime
/** The silent build waits 200 ms for an async product instead of the production window. */
const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)

const text = (res: ServerResponse, status: number, body: string, headers = {}): void => {
  res.writeHead(status, { 'content-type': 'text/plain', ...headers })
  res.end(body)
}

/** `/<twin>/static/<name>`: the vulnerable router decodes `%2f` after routing and never confines the result. */
function serveStatic(twin: string, name: string, res: ServerResponse): void {
  const file = posix.resolve(WEB_ROOT, decodeURIComponent(name))
  if (twin === 'clean' && !file.startsWith(`${WEB_ROOT}${sep}`)) return text(res, 403, 'forbidden')
  return existsSync(file) ? text(res, 200, readFileSync(file, 'utf8')) : text(res, 404, 'none')
}

/** `PUT /<twin>/template`: the vulnerable build renders `<%= a*b %>` of the uploaded template; the other shows it as text. */
const render = (twin: string, template: string): string =>
  twin === 'vuln'
    ? template.replace(/<%= (\d+)\*(\d+) %>/g, (_m, a: string, b: string) =>
        String(BigInt(a) * BigInt(b)),
      )
    : template.replaceAll('<', '&lt;')

/** `POST /<twin>/upload`: the vulnerable build runs `<% File.write('<drop dir>/<name>', a*b) %>`; the other stores it. */
function runUpload(twin: string, body: string): void {
  const m = /<% File\.write\('([^']+)', (\d+)\*(\d+)\) %>/.exec(body)
  if (twin !== 'vuln' || !m) return
  const [, path = '', a = '', b = ''] = m
  // Only ever into the sentinel tree the host planted for this run.
  assert.ok(resolve(path).startsWith(join(realpathSync(tmpdir()), 'kovo-fs-')))
  writeFileSync(path, `${BigInt(a) * BigInt(b)}\n`)
  evaluated += 1
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const target = req.url ?? '/'
  received.push(target)
  const [, twin = '', route = '', ...rest] = target.split('?')[0]!.split('/')
  if (route === 'static') return serveStatic(twin, rest.join('/'), res)
  const body = Buffer.concat(chunks).toString('utf8')
  if (route === 'template') return text(res, 200, `<p>Hello ${render(twin, body)}</p>`)
  if (route === 'upload') {
    runUpload(twin, body)
    res.writeHead(200, { 'content-type': 'application/json' })
    return void res.end('{"ok":true}')
  }
  if (twin === 'redirect') {
    const location = new URL(target, origin).searchParams.get('to') ?? ''
    const status = req.method === 'POST' ? 307 : 302
    return text(res, status, 'moved', { location, 'set-cookie': 'sid=issued-on-redirect' })
  }
  return text(res, 200, 'landed')
}

const server = createServer((req, res) => void handle(req, res))

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer nk5-fixture' } },
    },
  })
})

after(async () => {
  drainWindow[Symbol.dispose]()
  await rt?.dispose()
  server.closeAllConnections()
  server.close()
  rmSync(WEB_ROOT, { recursive: true, force: true })
})

const labGrant = (extra: Partial<Grant> = {}): Grant => ({
  origin,
  tier: 3,
  allowLocalLab: true,
  maxRpsPerOrigin: 100,
  canRead: o => o === origin,
  audit: () => {},
  ...extra,
})

async function send(
  req: Partial<BrokerHttpRequest>,
  grant: Grant = labGrant(),
  options: ConstructorParameters<typeof RequestBroker>[0] = {},
) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    ...options,
  })
  try {
    return await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/',
        ...req,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  } finally {
    await broker.closeTransport()
  }
}

describe('ambiguous request targets', () => {
  const RAW = '/vuln/static/..%2f..%2fetc%2fmotd'

  test('a single local-lab hop sends the path verbatim; one that follows redirects is refused', async () => {
    received.length = 0
    const res = await send({ pathAndQuery: RAW, followRedirects: false })
    assert.notEqual(res.status, 0)
    assert.deepEqual(received, [RAW])
    await assert.rejects(send({ pathAndQuery: RAW }), { reasonCode: 'malformed_path' })
    assert.deepEqual(received, [RAW], 'nothing more was sent')
  })

  test('every reading is held against the denylists', async () => {
    const spellings = [
      '/public/..%2fadmin/users', // decoded, then dot-resolved
      '/admin/..%2fpublic', // as spelled
      '/x/a%2fb/..%2f..%2f..%2fadmin', // two levels past the first
      '/a%2fb/../../admin/x', // dot-resolved without decoding
      '/public/..%5cadmin', // backslash separators
      '/public/%2e%2e%2f%252e%252e%2fadmin', // decoded twice
    ]
    for (const pathAndQuery of spellings) {
      const single = { pathAndQuery, followRedirects: false }
      const explicit = new RequestAdmissionEngine({
        env: { KOVO_ALLOW_LOCAL_LAB: '1' },
        explicitDenylist: { pathPrefixes: ['/admin'] },
      })
      await assert.rejects(
        send(single, labGrant(), { admissionEngine: explicit }),
        { reasonCode: 'explicit_denylist' },
        pathAndQuery,
      )
      const scopePolicy = {
        mode: 'ephemeral_lab' as const,
        targetOrigins: [origin],
        routeDenylist: ['/admin'],
      }
      await assert.rejects(
        send(single, labGrant({ scopePolicy })),
        { reasonCode: 'staging_denylist' },
        pathAndQuery,
      )
      const other = { ...scopePolicy, routeDenylist: ['/billing'] }
      const sent = await send(single, labGrant({ scopePolicy: other }))
      assert.equal(sent.status, 200, `${pathAndQuery} is on no denylist`)
    }
    await assert.rejects(
      send({ pathAndQuery: '/static/..%2f.%2fetc%2f.%2fshadow', followRedirects: false }),
      { reasonCode: 'destructive_payload' },
    )
  })

  test('an ambiguous write is on no sandbox allowlist, and its approver is asked about the path as sent', async () => {
    const asked: string[] = []
    const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
    const admit = (pathAndQuery: string, grant: Partial<Grant>) =>
      engine.admit(
        { kind: 'http', origin, method: 'POST', pathAndQuery, singleHop: true, body: '{}' },
        labGrant(grant),
      )
    const allowlist = {
      tier: 2 as const,
      sandboxWriteAllowlist: [{ origin, method: 'POST' as const, pathPattern: '/api/items' }],
    }
    const supervised = {
      scopePolicy: { mode: 'ephemeral_lab' as const, targetOrigins: [origin] },
      isStateChangeApproved: (_origin: string, _method: string, pathAndQuery: string) => {
        asked.push(pathAndQuery)
        return pathAndQuery === '/api/items'
          ? ({ kind: 'approved' } as const)
          : ({ kind: 'denied', reason: 'tier3_approval_required', message: 'ask' } as const)
      },
    }
    assert.equal(admit('/api/items', supervised).allowed, true)
    assert.equal(admit('/api/x%2f..%2fitems', supervised).outcome, 'require_approval')
    assert.deepEqual(asked, ['/api/items', '/api/x%2f..%2fitems'], 'never as the route it may mean')
    assert.equal(admit('/api/items', allowlist).reasonCode, 'allowed_sandbox_allowlist')
    assert.equal(admit('/api/x%2f..%2fitems', allowlist).reasonCode, 'tier_insufficient')
  })

  test('a path every parser reads alike is canonical', () => {
    const target = classifyRequestTarget('/a/b?x=..%2f', new URL('/a/b?x=..%2f', origin), true)
    assert.deepEqual(target, { kind: 'canonical', path: '/a/b?x=..%2f' })
    const dotted = (single: boolean) =>
      classifyRequestTarget('/./a', new URL('/./a', origin), single)
    assert.deepEqual(dotted(true), { kind: 'ambiguous', raw: '/./a', readings: ['/./a', '/a'] })
    assert.deepEqual(dotted(false), { kind: 'canonical', path: '/a' })
  })

  for (const twin of ['vuln', 'clean'] as const) {
    test(`file_boundary through an encoded path segment: ${twin}`, async () => {
      const out = await rt.kernel.runProofScript({
        oracle: 'file_boundary',
        mode: 'out_of_root_read',
        args: { base: `/${twin}/static/`, webRoot: WEB_ROOT },
        script: `
          const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
          const read = name => kovo.user('member').fetch(kovo.args.base + name)
          await kovo.control('baseline', () => read('index.txt'))
          await kovo.control('benignControl', () => read('notes.txt'))
          await kovo.probe(() => read('..%2f'.repeat(12) + s.path.slice(1).replaceAll('/', '%2f')))
        `,
      })
      assert.equal(out.confirmed, twin === 'vuln', JSON.stringify([out.reasonCode, out.hint]))
      assert.ok(
        received.some(t => t.startsWith(`/${twin}/static/..%2f..%2f`)),
        'the wire carried the encoded separators',
      )
    })
  }
})

describe('binary response custody', () => {
  const SECRET = 'caller-named-secret-value-9d41c7'
  const JWT = `eyJ${'hbGciOiJIUzI1NiJ9'}.eyJzdWIiOiJhIn0.${'c2lnbmF0dXJlLXZhbHVl'}`
  const HEAD = Buffer.from([0x53, 0x51, 0x4c, 0x00, 0xff, 0x80, 0x0a])
  const TAIL = Buffer.from([0x0a, 0x00, 0xfe, 0x81])
  const CANARY = `kovo_b_${randomUUID().replaceAll('-', '')}`
  const secrets = [{ value: SECRET, placeholder: '[s]' }]
  const custodyOf = (bytes: Buffer, canaries: readonly string[] = [], clipped = false) => {
    const rawBody = bytes.toString('utf8')
    return projectResponseBodyCustody(bytes, {
      ...{ rawBody, safeBody: redact(rawBody, secrets), effectiveSecrets: secrets },
      ...{ canaries, clipped },
    })
  }
  const maskedOf = (...args: Parameters<typeof custodyOf>) => {
    const c = custodyOf(...args)
    assert.ok(c.outcome === 'masked', c.outcome)
    return { ...c, bytes: Buffer.from(c.rawResponseBodyBase64, 'base64') }
  }

  test('exact and credential-shaped runs are overwritten at equal length; every other byte stays', () => {
    const body = Buffer.concat([HEAD, Buffer.from(SECRET), TAIL, Buffer.from(JWT), TAIL])
    const { bytes, maskedSpanCount } = maskedOf(body)
    const stars = (s: string) => Buffer.alloc(s.length, '*')
    assert.deepEqual(bytes, Buffer.concat([HEAD, stars(SECRET), TAIL, stars(JWT), TAIL]))
    assert.equal(maskedSpanCount, 2)
    const again = custodyOf(bytes)
    assert.equal(again.outcome, 'preserved', 'a later redaction finds nothing more')
  })

  test('a peer canary survives even as a credential-named value; a body without one never gains it', () => {
    const row = (value: string) =>
      Buffer.concat([HEAD, Buffer.from(`api_key=${value}\nauth_token=${JWT}\n`), TAIL])
    const vuln = maskedOf(row(CANARY), [CANARY]).bytes
    assert.ok(vuln.includes(CANARY))
    assert.equal(vuln.includes(JWT), false)
    const clean = maskedOf(row('own-opaque-value-123'), [CANARY]).bytes
    assert.equal(clean.includes(CANARY), false)
  })

  test('an exact secret containing a canary is masked whole; a non-ASCII secret is found by its octets', () => {
    const inside = [{ value: `x${CANARY}y`, placeholder: '[s]' }]
    const bytes = Buffer.concat([HEAD, Buffer.from(`x${CANARY}y`), TAIL])
    const c = projectResponseBodyCustody(bytes, {
      ...{ rawBody: bytes.toString('utf8'), safeBody: 'x', effectiveSecrets: inside },
      ...{ canaries: [CANARY], clipped: false },
    })
    assert.ok(c.outcome === 'masked')
    assert.equal(Buffer.from(c.rawResponseBodyBase64, 'base64').includes(CANARY), false)
    const accented = 'pässwörd-value'
    const b2 = Buffer.concat([HEAD, Buffer.from(accented), TAIL])
    const c2 = projectResponseBodyCustody(b2, {
      ...{ rawBody: b2.toString('utf8'), safeBody: 'x', canaries: [], clipped: false },
      effectiveSecrets: [{ value: accented, placeholder: '[s]' }],
    })
    assert.ok(c2.outcome === 'masked')
    assert.equal(Buffer.from(c2.rawResponseBodyBase64, 'base64').length, b2.length)
    assert.equal(Buffer.from(c2.rawResponseBodyBase64, 'base64').includes('sswö'), false)
  })

  test('a secret cut by the response ceiling is masked from its first byte', () => {
    const cut = Buffer.concat([HEAD, Buffer.from(SECRET.slice(0, 12))])
    const rawBody = cut.toString('utf8')
    const c = projectResponseBodyCustody(cut, {
      ...{ rawBody, safeBody: `${rawBody.slice(0, -12)}[s]`, effectiveSecrets: secrets },
      ...{ canaries: [], clipped: true },
    })
    assert.ok(c.outcome === 'masked')
    assert.deepEqual(
      Buffer.from(c.rawResponseBodyBase64, 'base64').subarray(HEAD.length),
      Buffer.alloc(12, '*'),
    )
  })

  test('a secret in a checksummed archive still withholds the bytes', () => {
    const data = Buffer.from(`name,${SECRET}\n`)
    for (const body of [gzipSync(data), zipOf([{ name: 'a.csv', data, deflate: false }])])
      assert.equal(custodyOf(body).outcome, 'secret_scrubbed')
  })
})

describe('server-side code in an upload', () => {
  const EXPR = '<%= 48611*50021 %>'
  const mint = { mintKind: 'template_eval', text: EXPR } as const
  const parts = (content: string) => [
    { name: 'file', filename: 'a.erb', contentType: 'text/plain', content },
  ]
  const isolated = { hopCustody: 'isolated_prove', execMints: [mint] } as const

  test('is admitted only in the part carrying a host mint, on an isolated local-lab proof hop', () => {
    const upload = { ...isolated, multipartParts: parts(`Hi ${EXPR}`) }
    const admitted = admitUploadBody(upload, true)
    assert.ok(admitted.kind === 'host_minted_exec')
    assert.equal(admitted.mintKind, 'template_eval')
    const base64 = Buffer.from(`\xff${EXPR}`, 'latin1').toString('base64')
    assert.equal(
      admitUploadBody({ ...isolated, bodyBase64: base64 }, true).kind,
      'host_minted_exec',
    )

    const refused = (req: Parameters<typeof admitUploadBody>[0], lab = true) =>
      assert.equal(admitUploadBody(req, lab).kind, 'refused')
    refused(upload, false)
    for (const hopCustody of [
      'shared_explore',
      'isolated_fork_explore',
      'host_choreography',
    ] as const)
      refused({ ...upload, hopCustody })
    refused({ ...upload, execMints: [] })
    refused({ ...isolated, multipartParts: parts('<%= File.read("x") %>') })
    refused({ ...isolated, multipartParts: [...parts(EXPR), ...parts('<?php echo 1;')] })
    refused({ ...isolated, bodyBase64: Buffer.from('<?php echo 1;').toString('base64') })
    assert.equal(
      admitUploadBody({ ...isolated, multipartParts: parts('hello') }, true).kind,
      'inert',
    )
  })

  test('a host mint never exempts the destructive-payload screen', async () => {
    const content = `${EXPR} rm -rf /`
    for (const body of [
      { multipartParts: parts(content) },
      { bodyBase64: Buffer.from(content).toString('base64') },
    ])
      await assert.rejects(send({ method: 'POST', ...isolated, ...body }), /destructive-payload/)
  })

  for (const twin of ['vuln', 'clean'] as const) {
    test(`compute_expr through a raw template upload: ${twin}`, async () => {
      const seen = received.length
      const out = await rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        args: { url: `/${twin}/template` },
        script: `
          const m = kovo.mint('mathChallenge', { openDelim: '<%= ', closeDelim: ' %>' })
          const up = text => kovo.user('member').fetch(kovo.args.url, { method: 'PUT',
            headers: { 'content-type': 'text/plain' }, bodyBase64: btoa(text) })
          await kovo.control('benignControl', () => up(m.benign))
          await kovo.probe(() => up(m.expr))
        `,
      })
      assert.ok(received.length > seen + 1, 'the challenge upload reached the wire')
      assert.equal(out.confirmed, twin === 'vuln', JSON.stringify([out.reasonCode, out.hint]))
    })

    test(`blind_exec_sentinel challenges reach the target in a multipart upload: ${twin}`, async () => {
      const [seen, before] = [received.length, evaluated]
      const out = await rt.kernel.runProofScript({
        oracle: 'blind_exec_sentinel',
        mode: 'blind_exec',
        args: { url: `/${twin}/upload` },
        script: `
          const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-upload' })
          const c = kovo.mint('blindExecChallenge',
            { template: "<% File.write('" + s.dir + "/k', {a}*{b}) %>" })
          const up = value => kovo.user('member').fetch(kovo.args.url, {
            method: 'POST',
            multipart: [{ name: 'file', filename: 'page.erb', contentType: 'text/plain', value }] })
          kovo.mint('fsSnapshot')
          await kovo.control(() => up(c.control))
          kovo.mint('fsSnapshot')
          await up(c.exprA)
          kovo.mint('fsSnapshot')
          await kovo.probe(() => up(c.exprB))
          kovo.mint('fsSnapshot')
        `,
      })
      assert.ok(received.length >= seen + 3, 'the control and both challenges reached the wire')
      // The kernel compares whole request planes, which a per-request multipart boundary changes: the vulnerable
      // build's own evaluation is what this admission owes, and the build that only stores the file never confirms.
      if (twin === 'vuln') assert.ok(evaluated >= before + 2, 'both challenges were evaluated')
      else assert.deepEqual([evaluated, out.confirmed], [before, false])
    })
  }
})

describe('refused redirects', () => {
  const via = (location: string) => `/redirect?to=${encodeURIComponent(location)}`
  const refusals = {
    out_of_scope: 'http://127.0.0.1:1/elsewhere',
    local_lab_redirect_escape: 'https://outside.example/login',
    malformed_location: 'http://[broken',
    malformed_path: '/next/..%2fadmin',
  } as const

  for (const [reasonCode, location] of Object.entries(refusals)) {
    test(`${reasonCode} settles the received 3xx and sends nothing further`, async () => {
      received.length = 0
      const audits: string[] = []
      const audit: Grant['audit'] = (outcome, o) => void audits.push(`${outcome} ${o}`)
      const res = await send({ pathAndQuery: via(location) }, labGrant({ audit }))
      assert.equal(res.status, 302)
      assert.equal(res.respHeaders.location, location)
      assert.equal(res.setCookies.length, 1)
      assert.equal(res.body, 'moved')
      assert.deepEqual(res.redirectOutcome, {
        ...{ kind: 'redirect_refused', reasonCode },
        refusedTarget: location.startsWith('/') ? `${origin}${location}` : location,
      })
      assert.equal(res.finalOrigin, origin)
      assert.deepEqual(res.redirectPaths, [])
      assert.equal(received.length, 1)
      assert.ok(
        audits.some(a => a.startsWith('denied ')),
        'the refusal is audited',
      )
    })
  }

  test('a loop stops at the redirect limit; an allowed redirect is followed', async () => {
    received.length = 0
    const loop = await send({}, labGrant(), {
      transport: async () => ({ status: 302, headers: { location: '/again' }, body: '' }),
    })
    assert.ok(loop.redirectOutcome?.kind === 'redirect_refused')
    assert.equal(loop.redirectOutcome.reasonCode, 'redirect_limit')
    const landed = await send({ pathAndQuery: via('/home') })
    assert.equal(landed.body, 'landed')
    assert.deepEqual(landed.redirectOutcome, { kind: 'final' })
  })

  test('a redirected write that needs an approval still asks for it', async () => {
    const isStateChangeApproved: Grant['isStateChangeApproved'] = (_o, _m, path) =>
      path.startsWith('/redirect?')
        ? { kind: 'approved' }
        : { kind: 'denied', reason: 'tier3_approval_required', message: 'ask' }
    await assert.rejects(
      send(
        { method: 'POST', body: '{}', pathAndQuery: via('/other') },
        labGrant({ isStateChangeApproved }),
      ),
      BrokerApprovalRequired,
    )
  })

  test('an origin whose root redirects out of scope is alive, not refused', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const answer = (status: number, headers: Record<string, string>) => ({
      status,
      headers,
      body: '',
    })
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transport: async url =>
        url.pathname === '/'
          ? answer(302, { location: 'https://sso.example/login' })
          : answer(404, {}),
    })
    const statuses: number[] = []
    try {
      const probe = await probeOriginLiveness(
        {
          ...{ broker, grant: labGrant(), signal: AbortSignal.timeout(5_000) },
          ...{ runId: 'default', assignmentId: 'nk5' },
          onExchange: ex => `ex-${statuses.push(ex.status)}`,
        },
        origin,
        { requestsUsed: 0, ceiling: 10, truncations: [] },
        5_000,
      )
      assert.equal(probe.kind, 'probed')
      assert.equal(statuses[0], 302, 'the redirect itself is recorded')
      assert.equal(probe.requests.length, probe.requestsUsed)
    } finally {
      await broker.closeTransport()
    }
  })
})
