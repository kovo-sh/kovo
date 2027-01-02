/**
 * Preloaded into every Kovo server a test spawns (`kovo-server.ts`): requests for a provider Kovo knows by name go to a
 * stand-in on this machine (OpenRouter: `openrouter-stand-in.ts`, port in KOVO_TEST_OPENROUTER_PORT; the others:
 * `named-provider-stand-in.ts`, port in KOVO_TEST_NAMED_PROVIDERS_PORT), or nowhere. The dashboard asks OpenRouter for a
 * model's hosts when the model sheet opens, and a test never touches the network.
 */
import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'

const PORT_VARIABLE = {
  'openrouter.ai': 'KOVO_TEST_OPENROUTER_PORT',
  'api.deepinfra.com': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
  'api.fireworks.ai': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
  'us.api.fireworks.ai': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
  'api.together.ai': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
  'us-api.together.ai': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
  'api.parasail.io': 'KOVO_TEST_NAMED_PROVIDERS_PORT',
}
/** Any public address: the server refuses to dial others. Nothing is ever sent to it. */
const ADDRESS = '1.1.1.1'
const isStoodInFor = name => Object.hasOwn(PORT_VARIABLE, name)
const portOf = name => Number(process.env[PORT_VARIABLE[name]] ?? 0)
const { lookup } = dns.promises
const { request } = https

dns.promises.lookup = async (name, options) => {
  if (!isStoodInFor(name)) return lookup(name, options)
  return portOf(name) ? [{ address: ADDRESS, family: 4 }] : []
}

https.request = (options, onResponse) => {
  const name = options?.servername
  if (!isStoodInFor(name)) return request(options, onResponse)
  const { method, path, headers, timeout } = options
  const port = portOf(name)
  const local = { host: '127.0.0.1', port, method, path, headers, timeout, agent: false }
  const sent = http.request(local, onResponse)
  // The server checks that it is connected to the address it looked up.
  sent.once('socket', socket => Object.defineProperty(socket, 'remoteAddress', { value: ADDRESS }))
  return sent
}
syncBuiltinESMExports()
