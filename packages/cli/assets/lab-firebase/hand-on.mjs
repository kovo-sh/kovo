// Hands a request that is not this service's on to the lab's stand-in for Google, which knows by the `Host` header whom it
// was meant for. The request and the answer pass as they are.
import http from 'node:http'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'

/** Headers of one connection, not of the message (RFC 9110 7.6.1). */
const OF_THE_CONNECTION = ['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']

/** @param {import('node:http').IncomingHttpHeaders} headers */
const ofTheMessage = headers => Object.fromEntries(Object.entries(headers).filter(([name]) => !OF_THE_CONNECTION.includes(name)))

/**
 * @param {import('./settings.mjs').Address} standIn @param {import('node:http').IncomingMessage} req @param {Buffer} body
 * @returns {Promise<{ status: number, headers: import('node:http').IncomingHttpHeaders, body: Buffer }>}
 */
export function handOn({ host, port }, req, body) {
  const headers = { ...ofTheMessage(req.headers), 'content-length': String(body.length) }
  return new Promise((resolve, reject) => {
    const asked = http.request({ host, port, method: req.method, path: req.url, headers, agent: false }, async answer => {
      try {
        const read = await readMessageBody(answer, null)
        resolve({ status: answer.statusCode ?? 502, headers: ofTheMessage(answer.headers), body: read })
      } catch (error) {
        reject(error)
      }
    })
    asked.on('error', reject)
    asked.end(body)
  })
}
