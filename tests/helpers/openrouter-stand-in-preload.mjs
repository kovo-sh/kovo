/**
 * Preloaded into every Kovo server a test spawns (`kovo-server.ts`): requests for openrouter.ai go to the stand-in on
 * this machine (`openrouter-stand-in.ts`, port in KOVO_TEST_OPENROUTER_PORT), or nowhere. The dashboard asks OpenRouter
 * for a model's hosts when the model sheet opens, and a test never touches the network.
 */
import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

const HOST = 'openrouter.ai'
/** Any public address: the server refuses to dial others. Nothing is ever sent to it. */
const ADDRESS = '1.1.1.1'
const port = Number(process.env.KOVO_TEST_OPENROUTER_PORT ?? 0)
const { lookup } = dns.promises
const { request } = https

dns.promises.lookup = async (name, options) =>
  name === HOST ? (port ? [{ address: ADDRESS, family: 4 }] : []) : lookup(name, options)

https.request = (options, onResponse) => {
  if (options?.servername !== HOST) return request(options, onResponse)
  const { method, path, headers, timeout } = options
  const local = { host: '127.0.0.1', port, method, path, headers, timeout, agent: false }
  const sent = http.request(local, onResponse)
  // The server checks that it is connected to the address it looked up.
  sent.once('socket', socket => Object.defineProperty(socket, 'remoteAddress', { value: ADDRESS }))
  return sent
}
syncBuiltinESMExports()
