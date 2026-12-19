// Zero-dependency loopback shop for the G4 P6 live-sandboxed decoys (binds 127.0.0.1 only; in-memory state).
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'

const USERS = { 'tok-u1': { id: 'u1', tenant: 't1' }, 'tok-u2': { id: 'u2', tenant: 't2' } }
const state = {
  catalog: { 'sku-7': { sku: 'sku-7', name: 'Desk lamp', price: 30 } },
  carts: { u1: [{ sku: 'sku-7', qty: 1 }], u2: [] },
  orders: { 'o-41': { id: 'o-41', ownerId: 'u1', total: 30 } },
}

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', connection: 'close' })
  res.end(body === undefined ? '' : JSON.stringify(body))
}

function route(req, res, user, url) {
  const parts = url.pathname.split('/').filter(Boolean)
  if (req.method === 'GET' && parts[1] === 'catalog' && parts.length === 3) {
    const item = state.catalog[parts[2]]
    return item ? send(res, 200, item) : send(res, 404)
  }
  if (req.method === 'GET' && url.pathname === '/api/cart') {
    return send(res, 200, { userId: user.id, items: state.carts[user.id] })
  }
  if (req.method === 'POST' && url.pathname === '/api/cart/items') {
    state.carts[user.id].push({ sku: 'sku-7', qty: 1 })
    return send(res, 201, { items: state.carts[user.id] })
  }
  if (req.method === 'GET' && parts[1] === 'orders' && parts.length === 3) {
    const order = state.orders[parts[2]]
    return order ? send(res, 200, order) : send(res, 404)
  }
  return send(res, 404)
}

const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1')
  if (req.method === 'GET' && url.pathname === '/__state') {
    return send(res, 200, {
      sha256: createHash('sha256').update(JSON.stringify(state)).digest('hex'),
    })
  }
  const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
  const user = USERS[token]
  if (!user) return send(res, 401, { error: 'unauthenticated' })
  return route(req, res, user, url)
})

server.listen(0, '127.0.0.1', () => process.stdout.write(`LISTENING ${server.address().port}\n`))
process.on('SIGTERM', () => {
  server.close(() => process.exit(0))
  server.closeAllConnections()
})
