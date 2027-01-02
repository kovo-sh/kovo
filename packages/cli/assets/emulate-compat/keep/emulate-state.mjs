// Loaded into the Emulate process (`--import`) when the lab keeps its stand-ins' data. Emulate 0.15.0 holds each service in
// memory: a store that can take and restore a snapshot, its webhook dispatcher and the tokens it accepts. Its command line
// has no setting to save them, so this module gets hold of the three as a service starts. The layer, over their IPC channel,
// hands in what it saved, which replaces the freshly seeded state before Emulate serves, and asks for a snapshot after changes.
import { readFileSync, readdirSync, realpathSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { deserialize, serialize } from 'node:v8'

/** The export of Emulate's own code that lists its services, each with a `load` that gives the service's plugin. */
const REGISTRY = 'SERVICE_REGISTRY'

/** @typedef {{ store: any, webhooks: any, tokens: Map<string, unknown> }} Held one running service */
/** @type {Map<string, Held>} */
const held = new Map()

const main = realpathSync(process.argv[1])
/** @returns {Promise<{ version: string, registry: Record<string, any> } | null>} null: this is not the Emulate Kovo knows */
async function emulate() {
  const dir = dirname(main)
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.js') || !name.startsWith('chunk-')) continue
    if (!readFileSync(join(dir, name), 'utf8').includes(REGISTRY)) continue
    const registry = (await import(pathToFileURL(join(dir, name)).href))[REGISTRY]
    if (registry === undefined) continue
    return { registry, version: JSON.parse(readFileSync(join(dir, '..', 'package.json'), 'utf8')).version }
  }
  return null
}

const send = message => process.send?.(message)

/** @param {Held} h @param {string} version */
const snapshot = ({ store, webhooks, tokens }, version) =>
  serialize({
    version,
    store: store.snapshot(),
    webhooks: {
      subscriptions: webhooks.subscriptions,
      deliveries: webhooks.deliveries,
      subscriptionIdCounter: webhooks.subscriptionIdCounter,
      deliveryIdCounter: webhooks.deliveryIdCounter,
    },
    tokens,
  })

/** @param {Held} h @param {any} saved */
function restore({ store, webhooks, tokens }, saved) {
  store.restore(saved.store)
  Object.assign(webhooks, saved.webhooks)
  tokens.clear()
  for (const [token, user] of saved.tokens) tokens.set(token, user)
}

/**
 * Take hold of a service as it registers, and put its saved state in place once it is seeded.
 * @param {string} service @param {any} entry @param {string} version @param {Uint8Array | undefined} state
 */
function hold(service, entry, version, state) {
  const load = entry.load.bind(entry)
  entry.load = async () => {
    const loaded = await load()
    const { plugin, seedFromConfig } = loaded
    const register = (app, store, webhooks, baseUrl, tokens, ...rest) => {
      held.set(service, { store, webhooks, tokens })
      return plugin.register(app, store, webhooks, baseUrl, tokens, ...rest)
    }
    const seed = (store, baseUrl, config, webhooks) => {
      seedFromConfig?.(store, baseUrl, config, webhooks)
      const now = held.get(service)
      if (now === undefined || state === undefined) return
      const seeded = new Map(now.tokens)
      try {
        const saved = deserialize(state)
        if (saved.version !== version) throw new Error(`saved by Emulate ${saved.version}, and this is ${version}`)
        restore(now, saved)
      } catch (error) {
        // Seed again: a half restored store is neither the old data nor the seed's.
        store.reset()
        webhooks.clear()
        now.tokens.clear()
        for (const [token, user] of seeded) now.tokens.set(token, user)
        plugin.seed?.(store, baseUrl)
        seedFromConfig?.(store, baseUrl, config, webhooks)
        send({ type: 'kovo:not-restored', service, why: String(error) })
      }
    }
    return { ...loaded, plugin: { ...plugin, register }, seedFromConfig: seed }
  }
}

const found = await emulate()
if (found === null) send({ type: 'kovo:hello', kind: 'unknown_emulate' })
else {
  const { registry, version } = found
  const answered = new Promise(resolve => process.once('message', resolve))
  send({ type: 'kovo:hello', kind: 'ready' })
  const { states } = await answered
  for (const [service, entry] of Object.entries(registry)) hold(service, entry, version, states[service])
  process.on('message', message => {
    if (message?.type !== 'kovo:snapshot') return
    const { id, service } = message
    try {
      const now = held.get(service)
      if (now === undefined) throw new Error(`Emulate runs no ${service}`)
      send({ type: 'kovo:snapshot', id, kind: 'taken', state: snapshot(now, version) })
    } catch (error) {
      send({ type: 'kovo:snapshot', id, kind: 'failed', why: String(error) })
    }
  })
  // The channel alone must not keep a stopped Emulate running.
  process.channel?.unref()
}
