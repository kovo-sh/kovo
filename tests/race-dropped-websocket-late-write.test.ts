/**
 * A WebSocket that breaks without a close frame is no finished exchange: the app may still write for it later. A race
 * between whose readbacks such a write lands looks like a double payment on an app that pays once, so it never confirms.
 * A WebSocket the app closed (its close frame may carry no status code), or one that broke before the proof
 * began, costs a real race nothing.
 *
 * The real path: loopback app, broker, prove host and kernel. Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { json, MEMBER } from './helpers/coupon-fork-lab.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Payment = 'pays_twice' | 'pays_once'
/** What the script does between the setup and the race. */
type Beside =
  | 'nothing'
  | 'socket_closed'
  | 'socket_closed_without_code'
  | 'socket_dropped'
  | 'upgrade_hung_up'
  | 'http_hung_up'

/** A close frame with status 1000. */
const CLOSE_1000 = Buffer.from([0x88, 0x02, 0x03, 0xe8])
/** RFC 6455 §5.5.1: a close frame may carry no body, so it names no status. */
const CLOSE_WITHOUT_CODE = Buffer.from([0x88, 0x00])
/** The script's own setup creates one order, then the serial twin's, then the burst twin's. */
const ORDERS_PER_ROUND = 3

interface Order {
  readonly nth: number
  balance: number
  paid: boolean
  underWay: Promise<Answer> | null
}
type Answer = readonly [status: number, body: unknown]

/**
 * An order app. `pays_twice` looks, waits, then marks the order paid; `pays_once` gives a repeat of a payment that is still
 * under way the answer of that one, so both arms of a burst are accepted and one is charged. Work that a broken
 * connection left behind charges the order of the burst twin while its race runs.
 */
async function orderApp(t: TestContext, payment: Payment) {
  const orders = new Map<string, Order>()
  let leftBehind = 0
  let lateWrites = 0
  const charge = async (order: Order): Promise<Answer> => {
    await delay(25)
    order.paid = true
    order.balance -= 10
    if (leftBehind > 0 && order.nth % ORDERS_PER_ROUND === 0) {
      leftBehind -= 1
      lateWrites += 1
      order.balance -= 10
    }
    return [200, { ok: true }]
  }
  const pay = async (order: Order): Promise<Answer> => {
    if (order.paid) return [409, { error: 'already_paid' }]
    if (payment === 'pays_twice') return charge(order)
    return (order.underWay ??= charge(order))
  }
  const { origin, server } = await listenDisposable(t, (req, res) => {
    req.resume().on('end', () => {
      if (req.url === '/hang-up') {
        leftBehind += 1
        return void req.socket.destroy()
      }
      if (req.headers.authorization !== MEMBER.member.headers.authorization)
        return json(res, 401, { error: 'session' })
      if (req.method === 'POST' && req.url === '/orders') {
        const id = randomUUID()
        orders.set(id, { nth: orders.size + 1, balance: 100, paid: false, underWay: null })
        return json(res, 201, { id })
      }
      const [, , id = '', op] = (req.url ?? '').split('/')
      const order = orders.get(id)
      if (order === undefined) return json(res, 404, { error: 'not_found' })
      if (op !== 'pay') return json(res, 200, { balance: order.balance })
      void pay(order).then(([status, body]) => json(res, status, body))
    })
  })
  server.on('upgrade', (req, socket) => {
    socket.on('error', () => {})
    if (req.url === '/upgrade_hung_up') {
      leftBehind += 1
      return void socket.destroy()
    }
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.once('data', () => {
      if (req.url === '/socket_closed') return void socket.end(CLOSE_1000)
      if (req.url === '/socket_closed_without_code') return void socket.end(CLOSE_WITHOUT_CODE)
      leftBehind += 1
      socket.destroy()
    })
  })
  return { origin, lateWrites: () => lateWrites }
}

const opensSocket = (path: string): string =>
  `await kovo.ws('member', { url: '/${path}', messages: [{ type: 'charge' }] })`

const scriptOf = (beside: Beside): string => `
  const member = kovo.user('member')
  await kovo.setup(async () => (await (await member.fetch('/orders', { method: 'POST', json: {} })).json()).id)
  ${
    beside === 'nothing'
      ? ''
      : beside === 'http_hung_up'
        ? "await member.fetch('/hang-up', { method: 'POST', json: {} }).catch(() => null)"
        : opensSocket(beside)
  }
  await kovo.probe(
    id => kovo.sync([1, 2].map(() => () => member.fetch('/orders/' + id + '/pay', { method: 'POST', json: {} }))),
    { observe: id => member.fetch('/orders/' + id), params: { statePath: '/balance' } },
  )`

async function scanOf(t: TestContext, payment: Payment) {
  const app = await orderApp(t, payment)
  const rt = await createSeamScanRuntime({
    ...{ target: app.origin, personas: MEMBER, targetHosting: 'host_process' },
  })
  t.after(() => rt.dispose())
  const factLog = rt.cell.seam.swarmRuntime?.factLog ?? assert.fail('the scan has a fact log')
  const prove = async (beside: Beside) => {
    const outcome = await rt.kernel.runProofScript({
      oracle: 'serial_twin_race',
      script: scriptOf(beside),
    })
    return { outcome, told: JSON.stringify(outcome) }
  }
  return { app, rt, factLog, prove }
}

const SAYS_UNFINISHED_SOCKET = /a WebSocket of this run ended without a close frame from the app/

describe('a race beside a connection that broke', () => {
  for (const beside of ['nothing', 'socket_closed', 'socket_closed_without_code'] as const)
    test(`the app that pays twice, ${beside}: confirmed`, async t => {
      const { factLog, prove } = await scanOf(t, 'pays_twice')
      const { outcome, told } = await prove(beside)
      const sockets = factLog.orderedExchanges().filter(f => f.method === 'WS')
      assert.equal(sockets.length > 0, beside !== 'nothing')
      assert.ok(sockets.every(f => f.status === 101))
      assert.equal(outcome.confirmed, true, told)
    })

  test('the app that pays once, nothing: not confirmed', async t => {
    const { prove } = await scanOf(t, 'pays_once')
    const { outcome, told } = await prove('nothing')
    assert.equal(outcome.confirmed, false, told)
    assert.equal(outcome.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding', told)
  })

  test('the app that pays once, http_hung_up: not confirmed', async t => {
    const { app, prove } = await scanOf(t, 'pays_once')
    const { outcome, told } = await prove('http_hung_up')
    assert.ok(app.lateWrites() > 0, 'the late write landed inside the race')
    assert.equal(outcome.confirmed, false, told)
    assert.match(told, /a state-changing request of this run was still in flight/)
  })

  for (const [beside, status] of [
    ['socket_dropped', 101],
    ['upgrade_hung_up', null],
  ] as const)
    test(`the app that pays once, ${beside}: not confirmed`, async t => {
      const { app, factLog, prove } = await scanOf(t, 'pays_once')
      const { outcome, told } = await prove(beside)
      const facts = factLog.orderedExchanges()
      const at = facts.findIndex(f => f.method === 'WS')
      assert.ok(at > 0, 'the WebSocket is on the fact log, after the first request')
      assert.equal(facts[at]?.status, status)
      assert.ok(at < facts.findIndex(f => f.method === 'GET'), 'and before the first readback')
      assert.ok(app.lateWrites() > 0, 'the late write landed inside the race')
      assert.equal(outcome.confirmed, false, told)
      assert.match(told, SAYS_UNFINISHED_SOCKET)
    })

  test('the app that pays twice, after a socket that broke before the proof: confirmed', async t => {
    const { factLog, rt, prove } = await scanOf(t, 'pays_twice')
    await rt.kernel.runExploreScript({ script: opensSocket('socket_dropped') })
    assert.ok(factLog.orderedExchanges().some(f => f.method === 'WS' && f.status === 101))
    const { outcome, told } = await prove('nothing')
    assert.equal(outcome.confirmed, true, told)
  })
})
