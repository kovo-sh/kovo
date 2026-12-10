/**
 * Chain / root-violation dedup drops "generic" hops from its keys. The generic-endpoint predicate reads the single
 * shared `isSharedUtilityRoute` vocabulary (no dedup-local word list, R2) and structurally excludes resource-instance
 * templates, so distinct data routes under a shared tree (`/api/public/invoices/:id`) stay distinct dedup keys.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  classifyCompositeChainOverlap,
  extractCompositeChainDedupSignature,
} from '../src/server/core/dedup/composite-chain-dedup-signature.ts'
import { isSharedUtilityRoute } from '../src/server/core/dedup/origin-policy.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from '../src/server/core/dedup/root-violation-edge.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const OVERLAP_OPTS = { originsEquivalent: true, vulnClassesEquivalent: true }

function twoHopSignature(chainId: string, terminal: { method: string; path: string }) {
  const sig = extractCompositeChainDedupSignature({
    origin: ORIGIN,
    compositeReceipt: {
      chainId,
      hops: [
        { hopId: 'h1', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orgs' } },
        {
          hopId: 'h2',
          target: { origin: ORIGIN, method: terminal.method, pathAndQuery: terminal.path },
        },
      ],
      terminalImpact: { terminalHopId: 'h2' },
    },
  })
  assert.ok(sig, chainId)
  return sig
}

describe('root-violation chain dedup: generic endpoints share one route vocabulary', () => {
  test('composites ending under distinct /public/** data routes stay two findings', () => {
    const invoices = twoHopSignature('chain-invoices', {
      method: 'GET',
      path: '/api/public/invoices/41',
    })
    const users = twoHopSignature('chain-users', { method: 'GET', path: '/api/public/users/7' })
    assert.equal(invoices.nonGenericHopKeys.size, 2)
    assert.notEqual(invoices.effectiveActionTerminalKey, users.effectiveActionTerminalKey)
    assert.equal(classifyCompositeChainOverlap(invoices, users, OVERLAP_OPTS), 'none')
    assert.equal(classifyCompositeChainOverlap(users, invoices, OVERLAP_OPTS), 'none')
  })

  test('clean twin: composites differing only in a shared auth terminal hop still collapse', () => {
    const token = twoHopSignature('chain-token', { method: 'POST', path: '/auth/token' })
    const oauth = twoHopSignature('chain-oauth', { method: 'POST', path: '/oauth/token' })
    assert.deepEqual([...token.nonGenericHopKeys], [...oauth.nonGenericHopKeys])
    assert.equal(token.effectiveActionTerminalKey, oauth.effectiveActionTerminalKey)
    assert.equal(classifyCompositeChainOverlap(token, oauth, OVERLAP_OPTS), 'collapse_in_place')
  })

  test('one shared route vocabulary: dedup never keeps a second, diverging route word list', () => {
    // Non-instance routes: the dedup predicate IS the shared `isSharedUtilityRoute` vocabulary, in both directions.
    for (const path of [
      '/',
      '/api/status',
      '/oauth/authorize',
      '/.well-known/jwks.json',
      '/assets/exports',
      '/auth/token',
      '/api/v1/me',
      '/API/SESSION',
      '/auth/invites/redeem',
      '/api/login/history',
      '/api/users/me',
      '/api/orders',
    ]) {
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), isSharedUtilityRoute(path), path)
    }
    // Resource-instance templates (structural `:id` after normalization) are never generic dedup endpoints.
    for (const path of [
      '/api/public/invoices/:id',
      '/static/reports/:id',
      '/api/public/users/7',
      '/auth/:id',
    ]) {
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), false, path)
    }
    assert.equal(
      isGenericSharedAuthOrUtilityEndpoint('   '),
      false,
      'blank endpoint is not a route',
    )
  })
})
