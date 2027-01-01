/**
 * @kernel A broken `%` escape in an address: a check that refuses on a match compares every reading a server may give
 * it, a check that credits on a match never accepts a second spelling.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
// First: loading the barrel before its parts settles their import cycle.
import '../src/server/oracle-invariants.ts'
import { resourceIdsInJson } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import {
  pathAddressesResource,
  readsCreatedObject,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import {
  decSeg,
  extractRouteTenantMarkers,
  matchesNormalizedCtrlPath,
  scanEntryTenantMarkers,
  type Entry,
} from '../src/server/kernel/receipts/composite-terminal-1.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

const ANN: ActorIdentity = {
  ...{ handle: 'ann', role: 'member', tenant: 't1', auth: 'bearer', sameSite: null },
}
const step = (id: string, method: string, path: string, json: unknown): ImpactStep => ({
  ...{ id, arm: id === 'probe' ? 'probe' : 'control', method, status: 200, actor: ANN },
  ...{ route: path, pathAndQuery: path, json, body: JSON.stringify(json) },
})

describe('pathAddressesResource polarity (@kernel)', () => {
  const ID = 'f1 100% wool'
  const BROKEN = '/api/files/f1%20100%%20wool'

  it('veto: a broken escape names the object in every reading', () => {
    assert.equal(pathAddressesResource(BROKEN, ID, 'veto'), true)
    assert.equal(pathAddressesResource(BROKEN, 'f1%20100%%20wool', 'veto'), true)
    assert.equal(pathAddressesResource('/api/files/%u0066%201%', 'f 1%', 'veto'), true)
    assert.equal(pathAddressesResource(BROKEN, 'f1 100 wool', 'veto'), false)
  })

  it('credit, also when no polarity is stated: a second spelling of a broken escape is no match', () => {
    assert.equal(pathAddressesResource(BROKEN, ID, 'credit'), false)
    assert.equal(pathAddressesResource(BROKEN, ID), false)
    assert.equal(pathAddressesResource('/api/files/f1%20100%25%20wool', ID, 'credit'), true)
  })

  it('readsCreatedObject never credits a read through a broken escape', () => {
    const before = step('before', 'GET', '/api/settings', { theme: 'dark' })
    const probe = step('probe', 'POST', '/api/files', { id: ID })
    const credited = (path: string): boolean => {
      const read = step('after', 'GET', path, { id: ID })
      return readsCreatedObject([before, probe, read], probe, read, resourceIdsInJson)
    }
    assert.equal(credited(BROKEN), false)
    assert.equal(credited('/api/files/f1%20100%25%20wool'), true, 'the well-formed address binds')
  })
})

describe('composite route readers (@kernel)', () => {
  const known = new Set(['acme', 'beta'])
  const markers = (path: string): string[] => [...extractRouteTenantMarkers(path, known)]

  // An admin tenant in the route refuses a last hop, but it also allows a first one, so it is never read a second way.
  it('a route names its tenant as sent: a broken escape names none', () => {
    assert.deepEqual(markers('/orgs/%61cme%3Bv=50%/users'), [])
    assert.deepEqual(markers('/x/50%%2F%61cme/users'), [])
    assert.deepEqual(markers('/orgs/%61cme;v=50%/users'), ['acme'], 'the `;` part is cut first')
  })

  it('credit: an exchange resolves no tenant from a broken escape, and one from a good one', () => {
    const resolved = (path: string): string[] => {
      const entry = { step: step('probe', 'GET', path, { ok: true }) } as unknown as Entry
      return [...scanEntryTenantMarkers(entry, known).markers]
    }
    assert.deepEqual(resolved('/orgs/%61cme%3Bv=50%/users'), [])
    assert.deepEqual(resolved('/orgs/%61cme%3Bv=50/users'), ['acme'])
  })

  it('the written-value search sees every reading; path matching sees no second spelling', () => {
    const tokens = decSeg('/members/50%/%61dmin').split(/[\s/]/)
    assert.ok(tokens.includes('admin'))
    assert.ok(tokens.includes('%61dmin'))
    assert.equal(matchesNormalizedCtrlPath('/files/%61b%/12', '/files/ab%/34'), false)
    assert.equal(matchesNormalizedCtrlPath('/files/%61b/12', '/files/ab/34'), true)
  })
})
