// The X.509 certificate of a signing key. Google publishes its token keys as certificates, and its libraries read them as
// such, but Node can only read certificates, not make them; this writes the few DER fields one needs. The certificate
// follows from the key alone: the same key always gives the same one. It never runs out (RFC 5280 4.1.2.5).
import { createHash, createPublicKey, sign } from 'node:crypto'

/** @param {number} tag @param {Buffer[]} parts */
function der(tag, ...parts) {
  const body = Buffer.concat(parts)
  if (body.length < 0x80) return Buffer.concat([Buffer.from([tag, body.length]), body])
  const hex = body.length.toString(16)
  const size = Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, 'hex')
  return Buffer.concat([Buffer.from([tag, 0x80 | size.length]), size, body])
}
const sequence = (...parts) => der(0x30, ...parts)
const time = text => der(0x18, Buffer.from(text, 'ascii'))

/** sha256WithRSAEncryption, with its empty parameters. */
const SHA256_RSA = sequence(der(0x06, Buffer.from('2a864886f70d01010b', 'hex')), der(0x05))
const COMMON_NAME = der(0x06, Buffer.from('550403', 'hex'))

/** @param {import('node:crypto').KeyObject} privateKey */
const publicPart = privateKey => createPublicKey(privateKey).export({ type: 'spki', format: 'der' })

/** The name a key goes by in token headers. @param {import('node:crypto').KeyObject} privateKey */
export const keyId = privateKey => createHash('sha1').update(publicPart(privateKey)).digest('hex')

/**
 * @param {import('node:crypto').KeyObject} privateKey an RSA key @param {string} commonName
 * @returns {string} PEM
 */
export function certificateOf(privateKey, commonName) {
  const name = sequence(der(0x31, sequence(COMMON_NAME, der(0x0c, Buffer.from(commonName, 'utf8')))))
  // The first byte keeps the serial number positive and without a leading zero.
  const serial = Buffer.concat([Buffer.from([0x01]), Buffer.from(keyId(privateKey), 'hex').subarray(0, 15)])
  const content = sequence(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, serial),
    SHA256_RSA,
    name,
    sequence(time('20000101000000Z'), time('99991231235959Z')),
    name,
    publicPart(privateKey),
  )
  const certificate = sequence(content, SHA256_RSA, der(0x03, Buffer.from([0]), sign('sha256', content, privateKey)))
  const lines = certificate.toString('base64').match(/.{1,64}/g) ?? []
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`
}
