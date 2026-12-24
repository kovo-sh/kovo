// The lab's trust bundle as an OpenSSL certificate directory (what `SSL_CERT_DIR` names): one certificate per file, each
// named `<subject hash>.<n>`, the layout `openssl rehash` writes. OpenSSL (so Python `ssl`, Ruby, PHP) finds an issuer by
// that name; Go and rustls read every file. The directory replaces the `SSL_CERT_FILE` variable, which an app that
// follows the Docker `<NAME>_FILE` secret convention reads as "the file that holds my SSL_CERT".
//
// Mounting the bundle over the OS bundle paths instead was rejected: Debian's OpenSSL reads the hashed directory and not
// `ca-certificates.crt`, `update-ca-certificates` in an entrypoint fails on a mounted file (EBUSY), and mounting one file
// out of a volume needs a Docker Engine newer than some Kovo reuses.
import { createHash, X509Certificate } from 'node:crypto'

/** DER string types OpenSSL folds before it hashes a name: UTF8, Printable, T61, IA5, Visible (one byte per char) ... */
const BYTE_STRINGS = Object.freeze({ 0x0c: 'utf8', 0x13: 'latin1', 0x14: 'latin1', 0x16: 'latin1', 0x1a: 'latin1' })
/** ... and BMPString (UTF-16, big-endian). */
const BMP_STRING = 0x1e

/** The DER element at `at`. @param {Buffer} der @param {number} at */
function element(der, at) {
  const first = der[at + 1]
  const lenBytes = first & 0x80 ? first & 0x7f : 0
  const body = at + 2 + lenBytes
  const length = lenBytes === 0 ? first : der.readUIntBE(at + 2, lenBytes)
  return { tag: der[at], start: at, body, end: body + length }
}

/** The elements inside a constructed DER element. @param {Buffer} der @param {{ body: number, end: number }} parent */
function children(der, parent) {
  const out = []
  for (let at = parent.body; at < parent.end; at = out[out.length - 1].end) out.push(element(der, at))
  return out
}

/** @param {number} tag @param {Buffer} body */
function encode(tag, body) {
  if (body.length < 0x80) return Buffer.concat([Buffer.from([tag, body.length]), body])
  const hex = body.length.toString(16)
  const length = Buffer.from(hex.padStart(hex.length + (hex.length % 2), '0'), 'hex')
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, body])
}

/** An attribute value as OpenSSL compares it: UTF-8, ASCII lower case, trimmed, runs of white space as one space. */
function foldValue(der, value) {
  const raw = der.subarray(value.body, value.end)
  const encoding = BYTE_STRINGS[value.tag]
  if (encoding === undefined && value.tag !== BMP_STRING) return der.subarray(value.start, value.end)
  const text = encoding === undefined ? Buffer.from(raw).swap16().toString('utf16le') : raw.toString(encoding)
  const folded = text
    .replace(/^[ \t\n\v\f\r]+|[ \t\n\v\f\r]+$/g, '')
    .replace(/[ \t\n\v\f\r]+/g, ' ')
    .replace(/[A-Z]/g, c => c.toLowerCase())
  return encode(0x0c, Buffer.from(folded, 'utf8'))
}

/** `openssl x509 -subject_hash` of a certificate. @param {string} pem @returns {string} 8 hex digits */
function subjectHash(pem) {
  const der = new X509Certificate(pem).raw
  const fields = children(der, children(der, element(der, 0))[0])
  // [0] version (absent in a v1 certificate), serial, signature algorithm, issuer, validity, then subject.
  const subject = fields[fields[0].tag === 0xa0 ? 5 : 4]
  const rdns = children(der, subject).map(rdn => {
    const pairs = children(der, rdn).map(pair => {
      const [type, value] = children(der, pair)
      return encode(0x30, Buffer.concat([der.subarray(type.start, type.end), foldValue(der, value)]))
    })
    return encode(0x31, Buffer.concat(pairs.sort(Buffer.compare)))
  })
  return createHash('sha1').update(Buffer.concat(rdns)).digest().readUInt32LE(0).toString(16).padStart(8, '0')
}

/**
 * The file name of each certificate of a PEM bundle, in bundle order.
 * @param {string} bundlePem @returns {string[]}
 */
export function certDirNames(bundlePem) {
  /** @type {Map<string, number>} */
  const taken = new Map()
  return (bundlePem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? []).map(pem => {
    const hash = subjectHash(pem)
    const n = taken.get(hash) ?? 0
    taken.set(hash, n + 1)
    return `${hash}.${n}`
  })
}
