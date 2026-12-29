/**
 * An app published on the default port of its scheme has an origin without a port (`http://localhost`). A fork of it gets
 * its own port, so the fork can be dialed like that of any other app; the forwarder itself still has to name its port.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  createLoopbackTargetDial,
  forkServableOrigin,
} from '../src/server/core/ports/universe-dial.ts'

const dial = (canonicalOrigin: string, loopbackOrigin: string) =>
  createLoopbackTargetDial({ forkId: 'fork-1', canonicalOrigin, loopbackOrigin } as Parameters<
    typeof createLoopbackTargetDial
  >[0])

for (const [scheme, host] of [
  ['http', 'localhost'],
  ['https', 'localhost'],
  ['http', '127.0.0.1'],
] as const)
  test(`a fork of ${scheme}://${host} is dialed on its own port`, () => {
    assert.equal(dial(`${scheme}://${host}`, `${scheme}://${host}:34001`)?.physicalPort, 34001)
    assert.equal(forkServableOrigin(`${scheme}://${host}`), true)
  })

test('a fork of an app on another port is dialed today', () => {
  assert.equal(dial('http://localhost:3000', 'http://localhost:34001')?.physicalPort, 34001)
})

test('clean twin: the live socket itself, and a host that is no loopback, are never a fork', () => {
  assert.equal(dial('http://localhost', 'http://localhost'), null)
  assert.equal(dial('http://localhost', 'http://localhost:80'), null)
  assert.equal(dial('http://app.example', 'http://app.example:34001'), null)
})
