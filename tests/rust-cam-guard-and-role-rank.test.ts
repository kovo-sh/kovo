/**
 * Soft redirect rank soundness:
 *   (a) a non-following member `302` never pairs against an owner `200` once the owner was itself redirected away on the
 *       same request (a followed landing, not a role-exclusive page);
 *   (b) a redirect-only reverse witness never inverts a declared, `403`-backed strict order, while a hard reverse `403`
 *       (or an undeclared side) still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

describe('a redirect-followed owner 200 never pairs against a non-following member 302', () => {
  const ORIGIN = 'http://app.local'
  let n = 0
  const page = (over: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
    exchangeId: `ex_${(n += 1)}`,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    credKey: 'principal_a_user',
    tenant: 'acme',
    requestHeaders: sentHeadersOf({ accept: 'text/html', cookie: 'sid=u' }),
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html><body>home</body></html>',
    ...over,
  })
  const redirect = (credKey: string) =>
    page({
      credKey,
      status: 302,
      requestHeaders: sentHeadersOf({ accept: 'text/html', cookie: `sid=${credKey}` }),
      responseHeaders: { location: '/dashboard' },
      responseBody: '',
    })

  it('records the page denial while the owner was never redirected (control)', () => {
    const ledger = new LiveRoleDenialLedger({})
    recordSequential(ledger, page({}))
    recordSequential(ledger, redirect('principal_a'))
    assert.equal(ledger.pairsRecorded, 1)
    assert.equal(ledger.pairs()[0]?.kind, 'page_denial')
  })

  it('refutes it once the owner itself was redirected away on the same request (either order)', () => {
    for (const ownerRedirectFirst of [true, false]) {
      const ledger = new LiveRoleDenialLedger({})
      if (ownerRedirectFirst) recordSequential(ledger, redirect('principal_a_user'))
      recordSequential(ledger, page({}))
      recordSequential(ledger, redirect('principal_a'))
      if (!ownerRedirectFirst) recordSequential(ledger, redirect('principal_a_user'))
      assert.equal(ledger.pairsRecorded, 0, `ownerRedirectFirst=${ownerRedirectFirst}`)
      assert.equal(ledger.witnesses().length, 0)
    }
  })

  it('keeps a hard member 403 against the same redirected owner', () => {
    const ledger = new LiveRoleDenialLedger({})
    recordSequential(ledger, redirect('principal_a_user'))
    recordSequential(ledger, page({}))
    recordSequential(
      ledger,
      page({
        credKey: 'principal_a',
        status: 403,
        requestHeaders: sentHeadersOf({ accept: 'text/html', cookie: 'sid=a' }),
      }),
    )
    assert.equal(ledger.pairsRecorded, 1)
  })

  it('never indexes an unauthenticated principal, including the ledger-local `none` spelling', () => {
    for (const anon of ['none', ' NONE ', 'anon', 'anonymous', 'unauthenticated', '']) {
      for (const side of ['owner', 'member'] as const) {
        const ledger = new LiveRoleDenialLedger({})
        recordSequential(ledger, page(side === 'owner' ? { credKey: anon } : {}))
        recordSequential(ledger, redirect(side === 'member' ? anon : 'principal_a'))
        assert.equal(ledger.pairsRecorded, 0, `${side}=${JSON.stringify(anon)}`)
        assert.equal(ledger.witnesses().length, 0)
      }
    }
  })
})

describe('a redirect-only reverse witness never inverts a declared 403-backed order', () => {
  const ROLES: Readonly<Record<string, string | null>> = {
    admin: 'admin',
    user: 'member',
    opaque: null,
  }
  const w = (owner: string, member: string, status: number, path: string) => ({
    tenant: 't1',
    origin: 'http://app.local',
    method: 'GET',
    pathAndQuery: path,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member, status },
  })
  const rank = (witnesses: ReturnType<typeof w>[]) =>
    createPersonaRankPort({
      vetoWitnesses: [],
      roleOf: p => ROLES[p] ?? null,
      rawRoleOf: () => null,
      witnesses,
    })

  it('admin outranks user despite a reverse GET / 302 witness when a 403 witness backs it', () => {
    const port = rank([w('admin', 'user', 403, '/admin/users'), w('user', 'admin', 302, '/')])
    assert.equal(port.outranks('admin', 'user', 't1'), true)
    assert.equal(port.outranks('user', 'admin', 't1'), false)
  })

  it('a hard reverse 403 still vetoes the pair', () => {
    const port = rank([w('admin', 'user', 403, '/admin/users'), w('user', 'admin', 403, '/me')])
    assert.equal(port.outranks('admin', 'user', 't1'), false)
    assert.equal(port.outranks('user', 'admin', 't1'), false)
  })

  it('a soft reverse redirect still vetoes without 403 backing or a declared strict order', () => {
    const redirectOnly = rank([w('admin', 'user', 302, '/admin'), w('user', 'admin', 302, '/')])
    assert.equal(redirectOnly.outranks('admin', 'user', 't1'), false)
    const undeclared = rank([w('opaque', 'user', 403, '/x'), w('user', 'opaque', 302, '/')])
    assert.equal(undeclared.outranks('opaque', 'user', 't1'), false)
    const inverted = rank([w('user', 'admin', 403, '/x'), w('admin', 'user', 302, '/')])
    assert.equal(inverted.outranks('user', 'admin', 't1'), false)
  })

  it('a reverse witness of unknown status stays a hard veto', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: p => ROLES[p] ?? null,
      witnesses: [
        w('admin', 'user', 403, '/admin/users'),
        { ...w('user', 'admin', 302, '/'), memberExchange: { persona: 'admin' } },
      ],
    })
    assert.equal(port.outranks('admin', 'user', 't1'), false)
  })
})
