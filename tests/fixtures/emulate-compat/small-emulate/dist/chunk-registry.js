// A small stand-in for Emulate 0.15.0 with the parts Kovo's layer takes hold of to keep its data: the service registry, a
// store with snapshots, a webhook dispatcher and the token map. Each service keeps notes: `POST /notes` with
// `{ text }` stores one, `GET /notes` lists them, and `POST /login/oauth/access_token` issues a token.
import { randomBytes } from 'node:crypto'

class Store {
  notes = []
  snapshot() {
    if (process.env.SMALL_EMULATE_NO_SNAPSHOT === '1') throw new Error('no snapshot today')
    return { notes: this.notes }
  }
  restore(saved) {
    this.notes = saved.notes
  }
  reset() {
    this.notes = []
  }
}

const plugin = {
  seed: store => store.notes.push('default'),
  register(app, store, _webhooks, _baseUrl, tokens) {
    app.answer = (method, path, body) => {
      if (path === '/login/oauth/access_token') {
        const token = `gho_${randomBytes(12).toString('hex')}`
        tokens.set(token, { login: 'ada' })
        return { access_token: token }
      }
      if (method === 'POST') store.notes.push(JSON.parse(body).text)
      return { notes: store.notes }
    }
  },
}
const seedFromConfig = (store, _baseUrl, config) => store.notes.push(...(config.notes ?? []))
const service = { load: async () => ({ plugin, seedFromConfig }) }

export const SERVICE_REGISTRY = { github: { ...service }, slack: { ...service } }
export const makeStore = () => new Store()
