/**
 * A lab's fake sign-in provider on loopback, wired as `kovo lab boot` wires it: the lab file and `.kovo/.env` go through
 * the CLI's real `lab-idp.mjs`, its plan is parsed by the server's own schema, the real provider serves it with a real
 * lab-CA leaf, and a CONNECT proxy stands in for the lab gate (it routes exactly the plan's hosts and refuses the rest).
 */
import assert from 'node:assert/strict'
import { createPublicKey, verify } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { labIdpProof } from '../../src/server/core/auth/lab-idp-challenge.ts'
import { labIdpConfigSchema } from '../../src/server/runtime/lab/lab-idp-config.ts'
import type { LabIdpConfig } from '../../src/server/runtime/lab/lab-idp-config.ts'
import { startLabIdp } from '../../src/server/runtime/lab/lab-idp-server.ts'

const PKG_SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const cli = (rel: string) => import(pathToFileURL(join(PKG_SRC, rel)).href)
export const labIdpCli: any = await cli('lab-idp.mjs')
const labCa: any = await cli('lab-ca.mjs')

export const KOVO_ID = 'kovo0000c0ffee'
const IMAGE = `sha256:${'a'.repeat(64)}`

/** The engine calls `planLabIdp` makes: find the Kovo server container and its image. */
export const imageEngine = {
  kovoProject: 'kovo',
  docker: async (args: string[]) => ({
    code: 0,
    stdout: args[0] === 'ps' ? `${KOVO_ID}\n` : `${IMAGE}\n`,
    stderr: '',
  }),
  compose: async () => assert.fail('planning never runs compose'),
}

export function labRepo(t: TestContext, manifest: unknown): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-idp-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  return repo
}

/** A CONNECT proxy sending `hosts` on 443 to `port`, refusing every other name. */
export async function connectGate(t: TestContext, hosts: readonly string[], port: number) {
  const sockets = new Set<net.Socket>()
  const gate = http.createServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', (req, socket: net.Socket) => {
    const [host, wanted] = String(req.url).split(':')
    if (!hosts.includes(host ?? '') || wanted !== '443')
      return socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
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

/** One HTTPS request to a routed host the way an app's container sends it: CONNECT, then TLS against the lab CA. */
function askThroughGate(
  lab: { proxy: { host: string; port: number }; caPem: string },
  href: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<LabAnswer> {
  const url = new URL(href)
  return new Promise((ok, fail) => {
    const tunnel = http.request({
      ...lab.proxy,
      method: 'CONNECT',
      path: `${url.hostname}:443`,
      agent: false,
    })
    tunnel.on('error', fail)
    tunnel.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy()
        return fail(new Error(`gate refused ${url.hostname}`))
      }
      const secure = tls.connect({ socket, servername: url.hostname, ca: [lab.caPem] }, () => {
        const body = init.body ?? ''
        const req = http.request(
          {
            createConnection: () => secure,
            method: init.method ?? 'GET',
            path: url.pathname + url.search,
            headers: {
              host: url.hostname,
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
      })
      secure.on('error', fail)
    })
    tunnel.end()
  })
}

export async function startIdpLab(t: TestContext, signIn: unknown, origins: string[]) {
  const repo = labRepo(t, { signIn })
  const file = labIdpCli.readLabSignIn(repo)
  assert.equal(file.kind, 'on', JSON.stringify(file))
  labIdpCli.mintSignInClients(repo, file)
  const plan = await labIdpCli.planLabIdp(imageEngine, repo, file, origins)
  assert.equal(plan.kind, 'on', JSON.stringify(plan))
  const config: LabIdpConfig = labIdpConfigSchema.parse(plan.config)
  const vendorRoutes: Array<{ host: string; vendor: string; label: string }> =
    labIdpCli.signInRoutes(file)
  const hosts = vendorRoutes.map(r => r.host)
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, hosts, Date.now())
  let nowMs = Date.now()
  const idp = await startLabIdp(config, { port: 0, hosts, cert: leaf.cert, key: leaf.key }, () => {
    return nowMs
  })
  t.after(() => idp.close())
  const proxy = await connectGate(t, hosts, idp.port)
  const edge = { proxy, caPem: ca.cert as string }
  const routes: LabVendorRoutes = {
    kind: 'gate',
    ...edge,
    hosts: vendorRoutes.map(({ host, vendor, label }) => ({ host, vendor, label })),
  }
  return {
    plan,
    config,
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
    proof: labIdpProof(account.password, request, account.email),
  })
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
