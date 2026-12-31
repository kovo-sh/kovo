// Per-lab certificate authority for transparent mode: an app that calls a faked vendor host (`api.stripe.com`) over
// HTTPS reaches Kovo's fake, so the fake must present a certificate for that name which the app trusts. Kovo creates
// one CA per lab with nothing but node:crypto (the CLI's pinned Node runtime: ECDSA P-256 keys, X.509 v3 encoded here
// in DER), and issues each Emulate sidecar one leaf certificate naming every vendor host it fakes.
//
//   where    `<kovoHome>/labs/<project>.ca/` (mode 700): `ca-key.pem` (mode 600), `ca.pem`, and one
//            `leaf-<compose service>.pem` (key + certificate, mode 600) per sidecar. Never inside the repo: the repo is
//            copied into Kovo's server and may be committed.
//   reuse    the CA and each leaf are kept across boots (so a reboot hands compose the same files and does not recreate
//            the sidecar) while they are valid; a leaf is reissued when its host names change or it nears expiry.
//   trust    lab app services trust the CA (`lab-egress.mjs` mounts it there). Kovo's own browsers trust it only for the
//            lab's faked vendor host names, only in that lab project's browser contexts, and only through the lab's
//            egress gate (`lab-vendor-routes.mjs`); never system-wide, never for another target. The egress gate never
//            terminates TLS.
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { rootCertificates } from 'node:tls'
import { writeFileDurable } from './durable-write.mjs'

/**
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {{ cert: string, key: string }} PemPair a PEM certificate and its PKCS#8 PEM private key
 * @typedef {{ composeService: string, hosts: string[], cert: string, key: string, files: { path: string, content: string }[] }}
 *   FakeLeaf the leaf one sidecar serves for the vendor `hosts` it fakes; `files`: what else it gets read-only beside it, for a
 *   service that is no image of its own (`lab-sign-in-services.mjs`)
 * @typedef {{ kind: 'off' }
 *   | { kind: 'on', routes: FakeRoute[], caPem: string, bundlePem: string, leaves: FakeLeaf[] }} TransparentPlan
 *   `off`: no vendor is faked, so no CA is created or mounted. `bundlePem`: the public roots of the CLI's Node runtime
 *   plus the lab CA, for tools whose CA variable replaces the system store instead of adding to it
 */

const DAY_MS = 24 * 60 * 60 * 1000
/** Validity: a lab CA lasts ten years; a leaf 397 days (the longest validity browsers and TLS stacks accept). */
const CA_VALIDITY_MS = 3650 * DAY_MS
const LEAF_VALIDITY_MS = 397 * DAY_MS
/** A leaf this close to expiry is reissued at the next boot. */
const LEAF_RENEW_MS = 30 * DAY_MS
/** notBefore lies this far in the past, so a container clock slightly behind the host still accepts the certificate. */
const CLOCK_SKEW_MS = 60 * 60 * 1000

const OID = Object.freeze({
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  commonName: '2.5.4.3',
  organization: '2.5.4.10',
  subjectKeyId: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  authorityKeyId: '2.5.29.35',
  extKeyUsage: '2.5.29.37',
  serverAuth: '1.3.6.1.5.5.7.3.1',
})

/** @param {number} n DER length octets */
function derLength(n) {
  if (n < 0x80) return Buffer.from([n])
  const bytes = []
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff)
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
/** @param {number} tag @param {Buffer[]} parts */
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body])
}
const seq = (...parts) => tlv(0x30, ...parts)
const set = (...parts) => tlv(0x31, ...parts)
/** A non-negative INTEGER from big-endian bytes. @param {Buffer} bytes */
const uint = bytes => tlv(0x02, bytes[0] & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes)
const bool = value => tlv(0x01, Buffer.from([value ? 0xff : 0]))
const octets = bytes => tlv(0x04, bytes)
/** A BIT STRING whose last byte has `unused` padding bits. */
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes)
const utf8 = text => tlv(0x0c, Buffer.from(text, 'utf8'))
const explicit = (n, inner) => tlv(0xa0 + n, inner)
/** @param {string} dotted */
function oid(dotted) {
  const [a, b, ...rest] = dotted.split('.').map(Number)
  const out = [40 * a + b]
  for (const n of rest) {
    const chunk = [n & 0x7f]
    for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift((v & 0x7f) | 0x80)
    out.push(...chunk)
  }
  return tlv(0x06, Buffer.from(out))
}
/** UTCTime through 2049, GeneralizedTime after (RFC 5280 4.1.2.5). @param {number} ms */
function time(ms) {
  const iso = new Date(ms).toISOString()
  const digits = iso.slice(0, 19).replace(/[-:T]/g, '')
  const year = Number(iso.slice(0, 4))
  return year < 2050 ? tlv(0x17, Buffer.from(`${digits.slice(2)}Z`)) : tlv(0x18, Buffer.from(`${digits}Z`))
}
/** @param {[string, string][]} rdns attribute OID and value */
const name = rdns => seq(...rdns.map(([type, value]) => set(seq(oid(type), utf8(value)))))
const extension = (type, critical, value) => seq(oid(type), ...(critical ? [bool(true)] : []), octets(value))
const sigAlg = seq(oid(OID.ecdsaWithSha256))

/** @param {Buffer} der @param {string} label */
const pem = (der, label) =>
  `-----BEGIN ${label}-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END ${label}-----\n`

/**
 * One X.509 v3 certificate signed with ECDSA SHA-256.
 * @param {{ subject: Buffer, issuer: Buffer, spki: Buffer, signer: import('node:crypto').KeyObject, notBefore: number,
 *   notAfter: number, extensions: Buffer[] }} parts
 */
function certificate({ subject, issuer, spki, signer, notBefore, notAfter, extensions }) {
  const serial = randomBytes(16)
  serial[0] &= 0x7f
  serial[0] |= 0x01
  const tbs = seq(
    explicit(0, uint(Buffer.from([2]))),
    uint(serial),
    sigAlg,
    issuer,
    seq(time(notBefore), time(notAfter)),
    subject,
    spki,
    explicit(3, seq(...extensions)),
  )
  const signature = sign('sha256', tbs, signer)
  return pem(seq(tbs, sigAlg, bits(signature)), 'CERTIFICATE')
}

const newKey = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
/** A key identifier: SHA-1 of the SubjectPublicKeyInfo (RFC 7093 allows any stable hash of the key). */
const keyId = spki => createHash('sha1').update(spki).digest()

/**
 * A new lab CA: basicConstraints CA (critical, path length 0), keyUsage keyCertSign + cRLSign (critical).
 * @param {string} project @param {number} now @returns {PemPair}
 */
export function createLabCa(project, now) {
  const { publicKey, privateKey } = newKey()
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const subject = name([
    [OID.organization, 'Kovo lab (trusted only inside this lab)'],
    [OID.commonName, `Kovo lab CA ${project}`],
  ])
  const cert = certificate({
    subject,
    issuer: subject,
    spki,
    signer: privateKey,
    notBefore: now - CLOCK_SKEW_MS,
    notAfter: now + CA_VALIDITY_MS,
    extensions: [
      extension(OID.basicConstraints, true, seq(bool(true), uint(Buffer.from([0])))),
      extension(OID.keyUsage, true, bits(Buffer.from([0x06]), 1)),
      extension(OID.subjectKeyId, false, octets(keyId(spki))),
    ],
  })
  return { cert, key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }
}

/**
 * A leaf certificate for `hosts`, signed by the lab CA: subjectAltName with every host, serverAuth, digitalSignature.
 * @param {PemPair} ca @param {string[]} hosts lowercase DNS names @param {number} now @returns {PemPair}
 */
export function issueLeaf(ca, hosts, now) {
  if (hosts.length === 0) throw new Error('a leaf certificate needs at least one host name')
  const caCert = new X509Certificate(ca.cert)
  const caSpki = caCert.publicKey.export({ type: 'spki', format: 'der' })
  const { publicKey, privateKey } = newKey()
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const cert = certificate({
    subject: name([[OID.commonName, hosts[0]]]),
    issuer: Buffer.from(caCert.raw.subarray(...subjectSpan(caCert.raw))),
    spki,
    signer: createPrivateKey(ca.key),
    notBefore: now - CLOCK_SKEW_MS,
    notAfter: Math.min(now + LEAF_VALIDITY_MS, Date.parse(caCert.validTo)),
    extensions: [
      extension(OID.basicConstraints, true, seq()),
      extension(OID.keyUsage, true, bits(Buffer.from([0x80]), 7)),
      extension(OID.extKeyUsage, false, seq(oid(OID.serverAuth))),
      extension(OID.subjectAltName, false, seq(...hosts.map(h => tlv(0x82, Buffer.from(h, 'ascii'))))),
      extension(OID.subjectKeyId, false, octets(keyId(spki))),
      extension(OID.authorityKeyId, false, seq(tlv(0x80, keyId(caSpki)))),
    ],
  })
  return { cert, key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }
}

/**
 * Where the subject Name sits in a DER certificate Kovo wrote (the leaf's issuer is the CA's subject, byte for byte).
 * @param {Buffer} der @returns {[number, number]}
 */
function subjectSpan(der) {
  /** @param {number} at @returns {{ start: number, body: number, end: number }} */
  const read = at => {
    const first = der[at + 1]
    const lenBytes = first & 0x80 ? first & 0x7f : 0
    let len = lenBytes ? 0 : first
    for (let i = 0; i < lenBytes; i++) len = len * 256 + der[at + 2 + i]
    const body = at + 2 + lenBytes
    return { start: at, body, end: body + len }
  }
  const tbs = read(read(0).body)
  let at = tbs.body
  // version [0], serial, signature algorithm, issuer, validity, then subject.
  for (let i = 0; i < 5; i++) at = read(at).end
  const subject = read(at)
  return [subject.start, subject.end]
}

const caDir = (home, project) => join(home, 'labs', `${project}.ca`)

/**
 * Delete the lab's CA folder, its private key included (`kovo lab down`); a later boot creates a new CA.
 * @param {string} home Kovo home @param {string} project
 */
export function removeLabCa(home, project) {
  rmSync(caDir(home, project), { recursive: true, force: true })
}

/**
 * The lab's CA, created on first use and kept while it is valid and its key matches.
 * @param {string} home Kovo home @param {string} project @param {number} now @returns {PemPair}
 */
export function ensureLabCa(home, project, now) {
  const dir = caDir(home, project)
  const certFile = join(dir, 'ca.pem')
  const keyFile = join(dir, 'ca-key.pem')
  if (existsSync(certFile) && existsSync(keyFile)) {
    const kept = { cert: readFileSync(certFile, 'utf8'), key: readFileSync(keyFile, 'utf8') }
    const x509 = new X509Certificate(kept.cert)
    if (x509.ca && x509.checkPrivateKey(createPrivateKey(kept.key)) && Date.parse(x509.validTo) - now > LEAF_RENEW_MS)
      return kept
  }
  const ca = createLabCa(project, now)
  writeFileDurable(keyFile, ca.key, 0o600)
  writeFileDurable(certFile, ca.cert, 0o644)
  return ca
}

/**
 * The leaf for one sidecar: the kept one while it names exactly `hosts`, was signed by this CA and is not near expiry,
 * else a new one.
 * @param {string} home @param {string} project @param {PemPair} ca @param {string} composeService @param {string[]} hosts
 * @param {number} now @returns {PemPair}
 */
function ensureLeaf(home, project, ca, composeService, hosts, now) {
  const file = join(caDir(home, project), `leaf-${composeService}.pem`)
  if (existsSync(file)) {
    const text = readFileSync(file, 'utf8')
    const at = text.indexOf('-----BEGIN CERTIFICATE-----')
    const kept = { key: text.slice(0, at), cert: text.slice(at) }
    const x509 = at > 0 ? new X509Certificate(kept.cert) : null
    const names = (x509?.subjectAltName ?? '').split(', ').map(s => s.replace(/^DNS:/, ''))
    if (
      x509 !== null &&
      names.join(',') === hosts.join(',') &&
      x509.verify(new X509Certificate(ca.cert).publicKey) &&
      Date.parse(x509.validTo) - now > LEAF_RENEW_MS
    )
      return kept
  }
  const leaf = issueLeaf(ca, hosts, now)
  writeFileDurable(file, `${leaf.key}${leaf.cert}`, 0o600)
  return leaf
}

/**
 * Transparent mode for a boot: with no faked vendor host, `off` (nothing created or mounted); else the lab CA, the
 * trust bundle, and one leaf per Emulate sidecar naming the hosts it fakes.
 * @param {string} home Kovo home @param {string} project @param {FakeRoute[]} routes @param {number} now
 * @returns {TransparentPlan}
 */
export function planTransparentMode(home, project, routes, now) {
  if (routes.length === 0) return { kind: 'off' }
  const ca = ensureLabCa(home, project, now)
  /** @type {Map<string, string[]>} */
  const bySidecar = new Map()
  for (const r of routes) bySidecar.set(r.composeService, [...(bySidecar.get(r.composeService) ?? []), r.host])
  const leaves = [...bySidecar]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([composeService, hosts]) => {
      const sorted = [...new Set(hosts)].sort()
      return { composeService, hosts: sorted, ...ensureLeaf(home, project, ca, composeService, sorted, now), files: [] }
    })
  const bundlePem = `${[...rootCertificates, ca.cert.trim()].join('\n')}\n`
  return { kind: 'on', routes, caPem: ca.cert, bundlePem, leaves }
}
