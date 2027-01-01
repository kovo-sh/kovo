/**
 * Rung-1 guard: every bound canary listener (HTTP, DNS UDP) keeps a persistent post-listen
 * `error` listener, so an accept/recv fault (EMFILE, ECONNRESET) is counted + logged instead of being
 * rethrown by EventEmitter as an uncaughtException that kills the process.
 */
import assert from 'node:assert/strict'
import type { EventEmitter } from 'node:events'
import { test } from 'node:test'
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'

type ListenerHandles = {
  listeners: {
    callback: (part: 'http') => { server: EventEmitter } | undefined
    dns: { socket: EventEmitter } | undefined
  }
}

test('post-listen errors on HTTP and DNS UDP listeners are counted, not thrown', async t => {
  const broker = new CanaryBroker({ dnsDomain: 'sink.canary.test' })
  const warnings: string[] = []
  t.mock.method(console, 'warn', (line: string) => {
    warnings.push(line)
  })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  await broker.startDnsListener({ dnsHost: '127.0.0.1', dnsPort: 0 })
  const { listeners } = broker as unknown as ListenerHandles
  const http = listeners.callback('http')?.server
  const emfile = Object.assign(new Error('accept EMFILE'), { code: 'EMFILE' })
  for (const [name, emitter] of [
    ['http', http],
    ['dns_udp', listeners.dns?.socket],
  ] as const) {
    assert.ok(emitter, `${name} listener should be bound`)
    assert.doesNotThrow(() => emitter.emit('error', emfile), `${name} error must not be uncaught`)
  }
  assert.doesNotThrow(() => http!.emit('error', emfile))
  const events = warnings.map(line => JSON.parse(line) as Record<string, unknown>)
  assert.deepEqual(
    events.map(e => [e.event, e.listener, e.code, e.count]),
    [
      ['canary_listener_error', 'http', 'EMFILE', 1],
      ['canary_listener_error', 'dns_udp', 'EMFILE', 1],
      ['canary_listener_error', 'http', 'EMFILE', 2],
    ],
  )
  // Listeners stay usable after the fault.
  assert.equal(broker.listenerInfo().running, true)
})
