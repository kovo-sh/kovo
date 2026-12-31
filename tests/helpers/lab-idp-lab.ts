/**
 * A lab's own `kovo-ext` service on loopback, wired as `kovo lab boot` wires it: the lab file and `.kovo/.env` go through
 * the CLI's real `lab-idp.mjs`, its config is parsed by the server's own schema, the real service serves it with a real
 * lab-CA leaf, and a CONNECT proxy stands in for the lab gate (it routes exactly the lab's hosts and refuses the rest).
 */
import assert from 'node:assert/strict'
import { createPublicKey, verify } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import { parseHTML } from 'linkedom'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { labIdpProof } from '../../src/server/core/auth/lab-idp-challenge.ts'
import {
  labExtConfigSchema,
  startLabExtService,
} from '../../src/server/runtime/lab/lab-ext-service.ts'
import type { LabIdpConfig } from '../../src/server/runtime/lab/lab-idp-config.ts'

const PKG_SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const cli = (rel: string) => import(pathToFileURL(join(PKG_SRC, rel)).href)
export const labIdpCli: any = await cli('lab-idp.mjs')
const labCa: any = await cli('lab-ca.mjs')
const labExt: any = await cli('lab-ext.mjs')
export const labExtState: any = await cli('lab-ext-state.mjs')

export function labRepo(t: TestContext, manifest: unknown): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-idp-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  return repo
}

/** A CONNECT proxy sending each `host:port` of `routes` to its loopback port, refusing every other one. */
export async function connectGate(t: TestContext, routes: ReadonlyMap<string, number>) {
  const sockets = new Set<net.Socket>()
  const gate = http.createServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', (req, socket: net.Socket) => {
    const port = routes.get(String(req.url))
    if (port === undefined) return socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
    const upstream = net.connect(port, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      upstream.pipe(socket).pipe(upstream)
    })
    for (const s of [socket, upstream]) {
      sockets.add(s)
      s.on('error', () => s.destroy())
    }
    socket.on('close', () => upstream.destroy())
  })
  await new Promise<void>(r => gate.listen(0, '127.0.0.1', r))
  t.after(async () => {
    sockets.forEach(s => s.destroy())
    gate.closeAllConnections()
    await new Promise(r => gate.close(r))
  })
  return { host: '127.0.0.1', port: (gate.address() as AddressInfo).port }
}

export interface LabAnswer {
  readonly status: number
  readonly location: string | null
  readonly body: string
}

/** One request to a routed host the way an app's container sends it: CONNECT, then TLS against the lab CA for `https`. */
function askThroughGate(
  lab: { proxy: { host: string; port: number }; caPem: string | null },
  href: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<LabAnswer> {
  const url = new URL(href)
  const at = `${url.hostname}:${url.port || '443'}`
  return new Promise((ok, fail) => {
    const tunnel = http.request({
      ...lab.proxy,
      method: 'CONNECT',
      path: at,
      agent: false,
    })
    tunnel.on('error', fail)
    tunnel.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy()
        return fail(new Error(`gate refused ${at}`))
      }
      const send = (stream: net.Socket) => {
        const body = init.body ?? ''
        const req = http.request(
          {
            createConnection: () => stream,
            method: init.method ?? 'GET',
            path: url.pathname + url.search,
            headers: {
              host: url.host,
              connection: 'close',
              'content-length': Buffer.byteLength(body),
              ...init.headers,
            },
          },
          answer => {
            let text = ''
            answer.on('data', c => (text += String(c)))
            answer.on('end', () =>
              ok({
                status: answer.statusCode ?? 0,
                location: answer.headers.location ?? null,
                body: text,
              }),
            )
          },
        )
        req.on('error', fail)
        req.end(body)
      }
      if (url.protocol === 'http:') return send(socket.on('error', fail) as net.Socket)
      const ca = [lab.caPem ?? assert.fail(`no lab CA for ${href}`)]
      const secure = tls.connect({ socket, servername: url.hostname, ca }, () => send(secure))
      secure.on('error', fail)
    })
    tunnel.end()
  })
}

const KOVO_ID = 'kovo0000c0ffee'
export const PROJECT_ID = '5e1f3c1a-0b1d-4f5e-9a55-2f6f7b1c9d10'
export const LAB_PROJECT = 'kovo-lab-app-a-0a1b2c3d'

/** An engine whose Kovo server has `dataDir` as its `/data` volume: `docker exec` runs the file command there. */
export const dataVolumeEngine = (dataDir: string, image = 'sha256:kovo') => ({
  docker: async (args: string[]) => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (args[0] === 'ps') return ok(`${KOVO_ID}\n`)
    if (args[0] === 'inspect')
      return ok(
        JSON.stringify({
          image,
          mounts: [{ Type: 'volume', Name: 'kovo_data', Destination: '/data' }],
        }),
      )
    assert.deepEqual(args.slice(0, 2), ['exec', KOVO_ID], args.join(' '))
    const [file = '', ...rest] = args.slice(2)
    return ok(
      execFileSync(
        file,
        rest.map(a => (a.startsWith('/data/') ? dataDir + a.slice(5) : a)),
        {
          encoding: 'utf8',
        },
      ),
    )
  },
})

/** The folder a lab's boot makes for its fakes in the server's data folder, linked to its project. `remove` it last. */
export async function labExtFolder() {
  const dataDir = mkdtempSync(join(tmpdir(), 'kx-'))
  const engine = dataVolumeEngine(dataDir)
  const prepared = await labExtState.prepareLabExt(engine, LAB_PROJECT)
  assert.equal(prepared.kind, 'ready', JSON.stringify(prepared))
  const linked = await labExtState.linkLabExt(engine, KOVO_ID, LAB_PROJECT, PROJECT_ID)
  assert.deepEqual(linked, { kind: 'done' })
  const remove = () => rmSync(dataDir, { recursive: true, force: true })
  return { dataDir, engine, dir: join(dataDir, prepared.place.subpath as string), remove }
}

interface HostRow {
  readonly host: string
  readonly vendor: string
  readonly label: string
}

export async function startIdpLab(t: TestContext, signIn: unknown, origins: string[]) {
  const repo = labRepo(t, { signIn })
  const file = labIdpCli.readLabSignIn(repo)
  assert.equal(file.kind, 'on', JSON.stringify(file))
  labIdpCli.mintSignInClients(repo, file)
  const plan = labIdpCli.planLabIdp(repo, file, origins)
  const { image, environment } = labExt.labExtService({
    image: 'i',
    volume: 'v',
    subpath: 's',
    signIn: plan,
  })
  assert.equal(image, 'i')
  // Compose turns `$$` back into `$`.
  const settings = labExtConfigSchema.parse(
    JSON.parse(environment.KOVO_LAB_EXT.replaceAll('$$', '$')),
  )
  const all: LabIdpConfig = settings.signIn ?? assert.fail('the lab file turns sign-in on')
  // Auth0's tenant has several clients, so it stands apart from the providers with one.
  const config = { ...all, providers: all.providers.filter(p => p.kind !== 'auth0') }
  const auth0 = all.providers.find(p => p.kind === 'auth0') ?? null
  const faked: HostRow[] = labIdpCli.signInRoutes(file)
  const issuers: HostRow[] = labIdpCli.labIssuerHosts(file)
  const vendorRoutes = [...faked, ...issuers]
  const hosts = faked.map(r => r.host)
  const ca = hosts.length === 0 ? null : labCa.createLabCa('app-a', Date.now())
  const leaf = ca && labCa.issueLeaf(ca, hosts, Date.now())
  let nowMs = Date.now()
  const { dataDir, dir, remove } = await labExtFolder()
  const problems: unknown[] = []
  const service = await startLabExtService({
    dir,
    config: settings,
    tls: leaf && { port: 0, hosts, cert: leaf.cert, key: leaf.key },
    pipes: labExt.LAB_EXT_PIPES.map((p: { socket: string }) => ({ socket: p.socket, port: 0 })),
    bind: '127.0.0.1',
    nowMs: () => nowMs,
    onFailure: err => problems.push(err),
    onSaveError: err => problems.push(err),
  })
  t.after(async () => {
    await service.close()
    remove()
    assert.deepEqual(problems, [])
  })
  const at = new Map<string, number>(hosts.map(host => [`${host}:443`, service.tlsPort ?? 0]))
  for (const { host } of issuers) at.set(`${host}:8080`, service.ports[0] ?? 0)
  const proxy = await connectGate(t, at)
  const edge = { proxy, caPem: (ca?.cert ?? null) as string | null }
  const routes: LabVendorRoutes = {
    kind: 'gate',
    ...edge,
    hosts: vendorRoutes.map(({ host, vendor, label }) => ({ host, vendor, label })),
  }
  return {
    dataDir,
    dir,
    ports: service.ports,
    plan,
    config,
    auth0,
    routes,
    edge,
    ask: (href: string, init?: Parameters<typeof askThroughGate>[2]) =>
      askThroughGate(edge, href, init),
    advance: (ms: number) => (nowMs += ms),
  }
}
export type IdpLab = Awaited<ReturnType<typeof startIdpLab>>

/** `POST` a form, as OAuth token endpoints take it. */
export const postForm = (lab: IdpLab, href: string, form: Record<string, string>) =>
  lab.ask(href, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form).toString(),
  })

/** Follow an authorize URL to the provider's sign-in page and answer it as `account`. */
export async function signInAt(
  lab: IdpLab,
  authorizeUrl: string,
  account: { email: string; password: string },
): Promise<LabAnswer> {
  const start = await lab.ask(authorizeUrl)
  assert.equal(start.status, 302, start.body)
  const page = new URL(start.location ?? '', authorizeUrl)
  const request = page.searchParams.get('request') ?? ''
  assert.notEqual(request, '', `expected the sign-in page, got ${page.href}`)
  return postForm(lab, page.href, {
    account: account.email,
    proof: labIdpProof(account.password, { origin: page.origin, request }, account.email),
  })
}

/** The one form of a page that posts itself: where it goes and what it holds. Nothing else is on the page beside its script. */
export function selfPostedForm({ status, body }: { status: number; body: string }) {
  assert.equal(status, 200, body)
  const { document } = parseHTML(body)
  const [form, ...others] = document.querySelectorAll('form')
  assert.ok(form !== undefined && others.length === 0, 'one form')
  assert.equal(form.getAttribute('method'), 'post')
  const inputs = [...form.querySelectorAll('input')]
  const tags = [...document.querySelectorAll('*')].map(({ localName }) => localName)
  const expected = ['title', 'form', ...inputs.map(() => 'input'), 'script']
  assert.deepEqual(
    tags.filter(tag => !['html', 'head', 'body'].includes(tag)),
    expected,
  )
  const fields = inputs.map(input => {
    assert.deepEqual([...input.getAttributeNames()], ['type', 'name', 'value'])
    return [input.getAttribute('name') ?? '', input.getAttribute('value') ?? ''] as const
  })
  return { action: form.getAttribute('action'), fields: Object.fromEntries(fields) }
}

const segment = (token: string, i: number): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[i] ?? '', 'base64url').toString('utf8'))

/** Claims of an ID token, after checking its RS256 signature against the published key set as a client library does. */
export function verifiedClaims(token: string, jwks: { keys: Array<Record<string, string>> }) {
  const jwk = jwks.keys.find(k => k['kid'] === segment(token, 0)['kid'])
  assert.ok(jwk, 'the token names a published key')
  const [head, body, signature] = token.split('.') as [string, string, string]
  const key = createPublicKey({ key: jwk, format: 'jwk' })
  assert.ok(
    verify('sha256', Buffer.from(`${head}.${body}`), key, Buffer.from(signature, 'base64url')),
    'the ID token signature verifies',
  )
  return segment(token, 1)
}
