// `emulate start --seed <file> --service <names>`, for the registry beside it, in Emulate's own order: register, seed, serve.
import { readFileSync } from 'node:fs'
import http from 'node:http'
import { SERVICE_REGISTRY, makeStore } from './chunk-registry.js'

const option = name => process.argv[process.argv.indexOf(name) + 1]
const config = JSON.parse(readFileSync(option('--seed'), 'utf8'))
const stops = []
const stop = () => {
  for (const end of stops) end()
  process.exit(0)
}
process.on('SIGTERM', stop)
// The layer is gone.
process.on('disconnect', stop)
for (const name of option('--service').split(',')) {
  const { plugin, seedFromConfig } = await SERVICE_REGISTRY[name].load()
  const app = {}
  const store = makeStore()
  const webhooks = {
    subscriptions: [],
    deliveries: [],
    subscriptionIdCounter: 1,
    deliveryIdCounter: 1,
    clear() {},
  }
  plugin.register(app, store, webhooks, config[name].baseUrl, new Map())
  plugin.seed(store, config[name].baseUrl)
  seedFromConfig(store, config[name].baseUrl, config[name], webhooks)
  const server = http.createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify(app.answer(req.method, req.url, body)))
  })
  stops.push(() => {
    server.close()
    server.closeAllConnections()
  })
  await new Promise(resolve => server.listen(config[name].port, '127.0.0.1', resolve))
}
process.send?.({ type: 'emulate:ready' })
