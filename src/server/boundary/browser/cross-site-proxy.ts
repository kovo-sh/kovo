/**
 * Mode 2 cross-site origin infrastructure (`layer: boundary`): a host-owned virtual origin (`kovo-xs-<hex>.invalid`)
 * Chromium reaches BY NAME through the authenticated loopback proxy, so a cross-site page is a real network document
 * (zero Playwright routing), while the proxy dials only the registered `127.0.0.1:<port>` of the host's own document
 * server (`LoopbackProxyPolicy.virtualUpstreams`).
 *
 * - HTTPS virtual origin (an `https:` target or a loopback `http:` target): a per-launch ephemeral ECDSA P-256 CA
 *   (`basicConstraints cA, pathlen:0`) signs one leaf for the virtual host; the server presents leaf + CA, and Chromium
 *   trusts ONLY that CA key through `--ignore-certificate-errors-spki-list=<ca-spki>` (Mode 2 launch only). The CA private
 *   key never leaves this process and dies with the session, so no other host can present a trusted chain.
 * - Plain-HTTP virtual origin ONLY for a non-loopback `http:` target (a lab alias): an HTTPS page could not reach it
 *   (mixed content), and the virtual upstream never admits CONNECT.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingMessage, RequestListener, Server, ServerResponse } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isProvenReadOnlyClientMessage } from '../../protocol/ws-client-message-proof.ts'
import type { LoopbackProxyPolicy } from '../egress/gateway.ts'
import { urlDialPort } from '../egress/gateway-http1.ts'
import type { CrossSiteLoopbackProxy, LoopbackForwardHop } from '../egress/gateway-types.ts'
import { CROSS_SITE_VIRTUAL_HOST, virtualUpstreamKey } from '../egress/gateway-virtual-upstream.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { defaultEgressBoundary } from '../egress/spi.ts'
import {
  browserRoutesIn,
  exactOriginProxyPolicy,
  type LoopbackRoutes,
} from '../egress/wire-target.ts'
import { createWsHandshakeWireObserver } from '../egress/ws-handshake-wire-observer.ts'
import { acquireUnderSignal } from './browser-resource-custody.ts'
import { handLabPagesOverHttp } from './cross-site-sent-policy.ts'

/** Chromium trust pin for the HTTPS virtual origin: base64 SHA-256 of the ephemeral CA's SubjectPublicKeyInfo. */
export interface CrossSiteSpkiPin {
  readonly kind: 'cross_site_ca_spki'
  readonly spkiSha256Base64: string
}

/** The virtual origin's TLS mode: HTTPS (with the CA pin Chromium must trust) or plain HTTP (no pin, no CONNECT). */
export type CrossSiteTls =
  | { readonly scheme: 'https:'; readonly pin: CrossSiteSpkiPin }
  | { readonly scheme: 'http:' }

export interface CrossSiteOrigin {
  /** Canonical virtual origin the canary document is served from (`https://kovo-xs-<hex>.invalid`). */
  readonly origin: string
  readonly tls: CrossSiteTls
  /** Exact-origin proxy for the target plus the virtual upstream; Chromium's ONLY egress. */
  readonly proxy: CrossSiteLoopbackProxy
  close(): Promise<void>
}

const CANARY_DOCUMENT = '<!doctype html><meta charset="utf-8"><title>kovo cross-site canary</title>'
// kovo-cap: physical:CROSS_SITE_CERT_VALIDITY — ephemeral leaf/CA lifetime (one launch); skew margin before now.
const CERT_SKEW_MS = 60 * 60 * 1000
const CERT_LIFETIME_MS = 24 * 60 * 60 * 1000

/** Mint a fresh `kovo-xs-<hex>.invalid` virtual host (`.invalid` is reserved: it can never name a real host). */
export function mintCrossSiteVirtualHost(): string {
  const { prefix, suffix } = CROSS_SITE_VIRTUAL_HOST
  return `${prefix}${randomBytes(8).toString('hex')}${suffix}`
}

/** HTTPS virtual origin for an `https:` or loopback `http:` target; plain HTTP only for a non-loopback `http:` one. */
export function crossSiteVirtualScheme(target: URL): 'https:' | 'http:' {
  return isTrustworthyCookieOrigin(target) ? 'https:' : 'http:'
}

// ---------------------------------------------------------------------------------------------
// Minimal DER X.509 v3 encoder (ECDSA P-256 / SHA-256 only)
// ---------------------------------------------------------------------------------------------

function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n])
  const bytes: number[] = []
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v % 256)
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body])
}
const seq = (...parts: Buffer[]) => tlv(0x30, ...parts)
const oid = (dotted: string): Buffer => {
  const [a = 0, b = 0, ...rest] = dotted.split('.').map(Number)
  const out = [40 * a + b]
  for (const v of rest) {
    const chunk = [v & 0x7f]
    for (let x = Math.floor(v / 128); x > 0; x = Math.floor(x / 128))
      chunk.unshift(0x80 | (x & 0x7f))
    out.push(...chunk)
  }
  return tlv(0x06, Buffer.from(out))
}
const derInt = (bytes: Buffer) =>
  tlv(0x02, (bytes[0] ?? 0) & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes)
const derBool = (v: boolean) => tlv(0x01, Buffer.from([v ? 0xff : 0]))
const octets = (b: Buffer) => tlv(0x04, b)
const bits = (b: Buffer, unused = 0) => tlv(0x03, Buffer.from([unused]), b)
/** RFC 5280 UTCTime `YYMMDDHHMMSSZ` (valid through 2049). */
const utcTime = (d: Date) => {
  const two = (n: number) => String(n).padStart(2, '0')
  const parts = [
    d.getUTCFullYear() % 100,
    d.getUTCMonth() + 1,
    d.getUTCDate(),
    d.getUTCHours(),
    d.getUTCMinutes(),
  ]
  return tlv(0x17, Buffer.from(`${parts.map(two).join('')}${two(d.getUTCSeconds())}Z`, 'ascii'))
}
const commonName = (cn: string) =>
  seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))))
const extension = (id: string, critical: boolean, value: Buffer) =>
  seq(oid(id), ...(critical ? [derBool(true)] : []), octets(value))
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'))

export interface MintedCert {
  readonly der: Buffer
  readonly key: KeyObject
  readonly spki: Buffer
}

function spkiOf(key: KeyObject): Buffer {
  return Buffer.from(key.export({ type: 'spki', format: 'der' }))
}

function signCertificate(tbs: Buffer, issuerKey: KeyObject): Buffer {
  return seq(tbs, ECDSA_SHA256, bits(sign('sha256', tbs, issuerKey)))
}

function tbsCertificate(p: {
  subject: string
  issuer: string
  spki: Buffer
  extensions: Buffer[]
  now: number
}): Buffer {
  const serial = randomBytes(16)
  // Positive with a non-zero leading byte: a minimal DER INTEGER (a 0x00 lead would be non-canonical DER).
  serial[0] = ((serial[0] ?? 0) & 0x3f) | 0x40
  return seq(
    tlv(0xa0, derInt(Buffer.from([2]))),
    derInt(serial),
    ECDSA_SHA256,
    commonName(p.issuer),
    seq(utcTime(new Date(p.now - CERT_SKEW_MS)), utcTime(new Date(p.now + CERT_LIFETIME_MS))),
    commonName(p.subject),
    p.spki,
    tlv(0xa3, seq(...p.extensions)),
  )
}

const keyId = (spki: Buffer) => createHash('sha1').update(spki).digest()

/** An ephemeral CA: its certificate, private key (never leaves this process), SPKI and subject name. */
export interface MintedCa extends MintedCert {
  readonly name: string
}

/** An ephemeral CA (`cA:TRUE, pathlen:0`, `keyCertSign|cRLSign`) named `<label> <hex>`. */
export function mintEphemeralCa(label: string, now = Date.now()): MintedCa {
  const caKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const caSpki = spkiOf(caKeys.publicKey)
  const name = `${label} ${randomBytes(4).toString('hex')}`
  const caTbs = tbsCertificate({
    subject: name,
    issuer: name,
    spki: caSpki,
    now,
    extensions: [
      extension('2.5.29.19', true, seq(derBool(true), derInt(Buffer.from([0])))),
      extension('2.5.29.15', true, bits(Buffer.from([0x06]), 1)),
      extension('2.5.29.14', false, octets(keyId(caSpki))),
    ],
  })
  return {
    der: signCertificate(caTbs, caKeys.privateKey),
    key: caKeys.privateKey,
    spki: caSpki,
    name,
  }
}

/** One `serverAuth` leaf for `host` (a DNS name SAN), signed by `ca`. */
export function mintEphemeralLeaf(ca: MintedCa, host: string, now = Date.now()): MintedCert {
  const leafKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const leafSpki = spkiOf(leafKeys.publicKey)
  const leafTbs = tbsCertificate({
    subject: host,
    issuer: ca.name,
    spki: leafSpki,
    now,
    extensions: [
      extension('2.5.29.19', true, seq()),
      extension('2.5.29.15', true, bits(Buffer.from([0x80]), 7)),
      extension('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),
      extension('2.5.29.17', false, seq(tlv(0x82, Buffer.from(host, 'ascii')))),
      extension('2.5.29.35', false, seq(tlv(0x80, keyId(ca.spki)))),
    ],
  })
  return { der: signCertificate(leafTbs, ca.key), key: leafKeys.privateKey, spki: leafSpki }
}

/** Per-launch ephemeral CA (`cA:TRUE, pathlen:0`, `keyCertSign|cRLSign`) and one `serverAuth` leaf for `host`. */
export function mintCrossSiteCertificates(
  host: string,
  now = Date.now(),
): { ca: MintedCert; leaf: MintedCert } {
  const ca = mintEphemeralCa('kovo cross-site CA', now)
  return { ca, leaf: mintEphemeralLeaf(ca, host, now) }
}

/** PEM of a minted DER certificate (Node's own X.509 parser re-encodes it; a malformed DER throws here). */
export function certificatePem(der: Buffer): string {
  return new X509Certificate(der).toString()
}

function spkiPinOf(spki: Buffer): CrossSiteSpkiPin {
  return {
    kind: 'cross_site_ca_spki',
    spkiSha256Base64: createHash('sha256').update(spki).digest('base64'),
  }
}

// ---------------------------------------------------------------------------------------------
// Virtual origin document server + proxy
// ---------------------------------------------------------------------------------------------

/**
 * Builds the virtual origin's request listener for the canonical lower-cased virtual `host` (the listener must answer a
 * misdirected `Host` header `421` itself). The only seam between the canary page and the route-serving origin server.
 */
export type CrossSiteOriginRequestHandler = (host: string) => RequestListener

/** The fixed canary document handler (GET/HEAD only) used for CORS reads and WebSocket probes. */
export const crossSiteCanaryHandler: CrossSiteOriginRequestHandler = host => {
  return (req: IncomingMessage, res: ServerResponse): void => {
    if (req.headers.host?.toLowerCase() !== host) return void res.writeHead(421).end()
    if (req.method !== 'GET' && req.method !== 'HEAD') return void res.writeHead(405).end()
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(CANARY_DOCUMENT),
    })
    res.end(req.method === 'HEAD' ? undefined : CANARY_DOCUMENT)
  }
}

async function listenLoopback(server: Server): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  return (server.address() as AddressInfo).port
}

function closeServer(server: Server): Promise<void> {
  server.closeAllConnections()
  return new Promise(resolve => server.close(() => resolve()))
}

/** Close the proxy and the document server; both always run, the first failure is rethrown (never swallowed). */
async function closeBoth(proxy: CrossSiteLoopbackProxy, server: Server): Promise<void> {
  const [proxyClosed, serverClosed] = await Promise.allSettled([proxy.close(), closeServer(server)])
  if (proxyClosed.status === 'rejected') throw proxyClosed.reason
  if (serverClosed.status === 'rejected') throw serverClosed.reason
}

/**
 * Whether the session records WebSocket handshake cookies: `sealed` HMACs each value under the session's own key as it
 * is observed; `unobserved` (a session with no cookie recording) taps nothing, so every lookup is `null`.
 */
export type WsHandshakeCookieCustody =
  | { readonly kind: 'sealed'; readonly hmac: (value: string) => string }
  | { readonly kind: 'unobserved' }

/**
 * Who judges a cross-site session's hops to the target before they leave. `guarded`: `admit` rejects a hop the host
 * refuses. `read_only`: the host's own fixed read script is the only traffic, so any other method is refused.
 */
export type CrossSiteTargetCustody =
  | { readonly kind: 'guarded'; readonly admit: (hop: LoopbackForwardHop) => Promise<void> }
  | { readonly kind: 'read_only' }

/** The proxy hook of `custody`: `guarded` judges every hop, a plaintext socket's upgrade and client messages included. */
function targetAdmissionOf(custody: CrossSiteTargetCustody): LoopbackProxyPolicy['admitForward'] {
  switch (custody.kind) {
    case 'read_only':
      return async hop => {
        // An `https:` target's tunnel carries the same fixed script's reads.
        if (hop.kind === 'request' && !isReplaySafeReadMethod(hop.method))
          throw new Error(`read-only session refused a ${hop.method} request`)
        if (hop.kind === 'ws_c2s_frame' && !isProvenReadOnlyClientMessage(hop))
          throw new Error('read-only session refused a WebSocket message')
      }
    case 'guarded':
      return custody.admit
    default:
      return assertNever(custody, 'CrossSiteTargetCustody')
  }
}

/**
 * The session's proxy: `target` alone (or one lab fork's copy of it, by `targetDial`) plus the host-owned virtual
 * upstreams, each dialed only at its registered loopback port. It passively observes the target's own plaintext
 * WebSocket upgrades (`ws-handshake-wire-observer.ts`). A page of a plain-HTTP lab origin (`isLabOrigin`) is handed its
 * policy without `upgrade-insecure-requests`, together with the policy as sent (`cross-site-sent-policy.ts`). It holds
 * nothing itself: the caller acquires what this resolves to (`acquireUnderSignal` in {@link openCrossSiteOrigin}).
 */
export function createCrossSiteLoopbackProxy(
  target: URL,
  routes: LoopbackRoutes,
  wsCookies: WsHandshakeCookieCustody,
  custody: CrossSiteTargetCustody,
  isLabOrigin: (origin: string) => boolean,
): Promise<CrossSiteLoopbackProxy> {
  const policy = {
    ...exactOriginProxyPolicy(target, targetAdmissionOf(custody)),
    ...routes,
    labTargetOrigin: isLabOrigin,
    transformResponseHeaders: handLabPagesOverHttp(isLabOrigin),
  }
  if (wsCookies.kind === 'unobserved') {
    return defaultEgressBoundary
      .createLoopbackProxy(policy)
      .then(proxy => ({ ...proxy, lookupWsHandshake: () => null }))
  }
  const observer = createWsHandshakeWireObserver(wsCookies.hmac)
  const targetAuthority = `${target.hostname}:${urlDialPort(target)}`
  // Only the target's own tunnels (the gateway never offers a virtual upstream's).
  const tapConnectTunnel = (authority: string) =>
    authority === targetAuthority ? observer.openTunnel() : null
  return defaultEgressBoundary
    .createLoopbackProxy({ ...policy, tapConnectTunnel })
    .then(proxy => ({ ...proxy, lookupWsHandshake: observer.lookupByKey }))
}

/** How a session reaches its virtual origin: the canary page's scheme and any extra host-registered upstreams. */
export interface CrossSiteOriginOptions {
  /**
   * Scheme of the canary page: {@link crossSiteVirtualScheme} for reads, or the target's own scheme for a cross-site
   * navigation, so the browser's `Origin` serialization is never nulled by an HTTPS -> HTTP downgrade.
   */
  readonly scheme: 'https:' | 'http:'
  /** Which copy of the target the session's pages reach: the live one, or ONE lab fork (never both). */
  readonly universe: LoginUniverse
  /** Extra loopback virtual upstreams (lab aliases such as `http://mock-idp:8080`); empty when the run has none. */
  readonly extraUpstreams: VirtualUpstreamMap
  /** Whether the proxy attests the cookies on the target's plaintext WebSocket upgrades, and under which key. */
  readonly wsCookies: WsHandshakeCookieCustody
  /** Who judges the session's hops to the target before they leave the proxy. */
  readonly custody: CrossSiteTargetCustody
  /** The approved lab origins (`isGrantedLabOrigin`), whose pages must load over plain HTTP. */
  readonly isLabOrigin: (origin: string) => boolean
}

/**
 * Open one virtual cross-site origin for `target`: the host's own document server (`serve`, e.g.
 * {@link crossSiteCanaryHandler}) on an ephemeral loopback port (TLS with a fresh CA when the scheme is HTTPS) and the
 * exact-origin proxy that reaches it as a virtual upstream, plus every extra upstream (an extra key colliding with the
 * virtual host or the target host fails closed).
 */
export async function openCrossSiteOrigin(
  target: URL,
  virtualHost: string,
  opts: CrossSiteOriginOptions,
  serve: CrossSiteOriginRequestHandler,
  signal: AbortSignal,
): Promise<CrossSiteOrigin> {
  const host = virtualHost.toLowerCase()
  if (!host.endsWith('.invalid') || host.includes(':') || host === target.hostname.toLowerCase())
    throw new Error(`cross_site_virtual_host_invalid: ${virtualHost}`)
  for (const key of opts.extraUpstreams.keys()) {
    const upstream = new URL(key).hostname.toLowerCase()
    if (upstream === host || upstream === target.hostname.toLowerCase())
      throw new Error(`cross_site_extra_upstream_collides: ${key}`)
  }
  const { scheme } = opts
  const handler = serve(host)
  let server: Server
  let tls: CrossSiteTls
  if (scheme === 'https:') {
    const { ca, leaf } = mintCrossSiteCertificates(host)
    server = createHttpsServer(
      {
        key: leaf.key.export({ type: 'pkcs8', format: 'pem' }),
        cert: certificatePem(leaf.der) + certificatePem(ca.der),
      },
      handler,
    )
    tls = { scheme, pin: spkiPinOf(ca.spki) }
  } else {
    server = createHttpServer(handler)
    tls = { scheme }
  }
  const port = await listenLoopback(server)
  const canonicalPort = scheme === 'https:' ? 443 : 80
  const upstreams = new Map([
    ...opts.extraUpstreams,
    [
      virtualUpstreamKey(scheme, host, canonicalPort),
      { host: '127.0.0.1' as const, port, allowConnect: scheme === 'https:' },
    ],
  ])
  let proxy: CrossSiteLoopbackProxy
  try {
    const routes = browserRoutesIn(opts.universe, upstreams)
    // Handed to the returned origin's `close()`; an abort mid-open disposes the late proxy (the server closes below).
    proxy = await acquireUnderSignal(signal, {
      acquire: () =>
        createCrossSiteLoopbackProxy(
          target,
          routes,
          opts.wsCookies,
          opts.custody,
          opts.isLabOrigin,
        ),
      adopt: () => undefined,
      dispose: opened => opened.close(),
    })
  } catch (err) {
    await closeServer(server)
    throw err
  }
  let closing: Promise<void> | null = null
  return {
    origin: `${scheme}//${host}`,
    tls,
    proxy,
    close: () => (closing ??= closeBoth(proxy, server)),
  }
}
