/**
 * C3 W0 F4 (Rung 1, hermetic, `$0`, < 5s), over the REAL `RunSurfaceAdapter` and hop tap: a literal path (slug or
 * undeclared route) is never folded into a declared template, and only a canonical, unscrubbed `2xx` is a live exemplar.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { discoveredOps, liveRoutes } from './helpers/route-coverage.ts'

function ledgerOf(declared: readonly string[]) {
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: 'http://app-a.test',
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  ledger.seedDeclaredRoutes(
    declared.map(op => {
      const [method, pathTemplate] = op.split(' ') as [string, string]
      return { method, pathTemplate }
    }),
  )
  let n = 0
  const send = (method: string, path: string, status: number, o: Partial<HopSpec> = {}) =>
    ledger.recordHop(
      tappedHop({
        exchangeId: `x${++n}`,
        persona: 'alice',
        method,
        url: `http://app-a.test${path}`,
        status,
        ...o,
      }),
    )
  return { ledger, send }
}

const REPO = '/orgs/{org}/repos/{repo}'
const REPO_OPS = [`GET ${REPO}`, `PATCH ${REPO}`]

test('a literal path and the declared template it may instantiate stay two routes', () => {
  const { ledger, send } = ledgerOf(REPO_OPS)
  send('GET', '/orgs/acme/repos/core', 200)
  assert.deepEqual(
    discoveredOps(ledger),
    REPO_OPS.map(op => op.replaceAll(/\{\w+\}/g, ':id')),
  )
  assert.deepEqual(liveRoutes(ledger), [
    { op: 'GET /orgs/acme/repos/core', statuses: [200], liveExemplar: '/orgs/acme/repos/core' },
  ])
})

test('a lab-fork or host-scrubbed answer is no live exemplar; a later canonical one is', () => {
  const { ledger, send } = ledgerOf([])
  const exemplar = () => liveRoutes(ledger)[0]?.liveExemplar
  const forkDial = {
    forkId: 'f1',
    loopbackOrigin: 'http://127.0.0.1:9',
    canonicalOrigin: 'http://app-a.test',
    s0Epoch: null,
    templateId: null,
  }
  send('GET', '/items/6', 200, { req: { forkDial } })
  send('GET', '/items/7', 200, { wireRoute: '/items/:id' })
  assert.equal(exemplar(), null)
  send('GET', '/items/8', 200)
  assert.equal(exemplar(), '/items/8')
})
