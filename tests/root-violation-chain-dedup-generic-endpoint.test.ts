/**
 * Chain / root-violation dedup drops "generic" hops from its keys. The generic-endpoint predicate reads only the
 * exact-endpoint layer (`isSharedUtilityEndpoint`) of the single shared route vocabulary (no dedup-local word list,
 * R2): every segment must be a declared token, so open subtrees (`/api/public/invoices`, `/oauth/authorize`) and
 * resource instances stay distinct dedup keys. Transparent-proxy aliasing alone reads the wider subtree layer.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { extractCompositeChainDedupSignature } from '../src/server/core/dedup/composite-chain-dedup-signature.ts'
import {
  isSharedUtilityEndpoint,
  isSharedUtilityRoute,
} from '../src/server/core/dedup/origin-policy.ts'
import { isGenericSharedAuthOrUtilityEndpoint } from '../src/server/core/dedup/root-violation-edge.ts'

const ORIGIN = 'http://127.0.0.1:4310'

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
    assert.notEqual(invoices.terminalKey, users.terminalKey)
    assert.notDeepEqual(invoices.nonGenericHopKeys, users.nonGenericHopKeys)
  })

  test('pmr-14cb0cdbbd8e: id-less collection terminals under a shared subtree stay two findings', () => {
    const invoices = twoHopSignature('chain-invoices', {
      method: 'GET',
      path: '/api/public/invoices',
    })
    const users = twoHopSignature('chain-users', { method: 'GET', path: '/api/public/users' })
    assert.equal(invoices.nonGenericHopKeys.size, 2)
    assert.equal(users.nonGenericHopKeys.size, 2)
    assert.notEqual(invoices.terminalKey, users.terminalKey)
    assert.notDeepEqual(invoices.nonGenericHopKeys, users.nonGenericHopKeys)
    for (const path of [
      '/assets/exports',
      '/static/reports',
      '/auth/invites',
      '/oauth/authorize',
    ]) {
      const a = twoHopSignature('chain-a', { method: 'GET', path })
      const b = twoHopSignature('chain-b', { method: 'GET', path: '/api/public/users' })
      assert.equal(a.nonGenericHopKeys.size, 2, path)
      assert.notDeepEqual(a.nonGenericHopKeys, b.nonGenericHopKeys, path)
    }
  })

  test('clean twin: composites differing only in a shared auth terminal hop share their hop keys', () => {
    const token = twoHopSignature('chain-token', { method: 'POST', path: '/auth/token' })
    const oauth = twoHopSignature('chain-oauth', { method: 'POST', path: '/oauth/token' })
    assert.deepEqual([...token.nonGenericHopKeys], [...oauth.nonGenericHopKeys])
  })

  test('one shared route vocabulary: dedup reads its exact-endpoint layer, aliasing the subtree layer', () => {
    // Exact endpoints (every segment a declared token): generic for dedup AND utility for aliasing.
    for (const path of [
      '/',
      '/api/status',
      '/auth/token',
      '/oauth/token',
      '/api/v1/me',
      '/API/SESSION',
      '/auth',
      '/public',
    ]) {
      assert.equal(isSharedUtilityEndpoint(path), true, path)
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), true, path)
      assert.equal(isSharedUtilityRoute(path), true, path)
    }
    // Open subtrees: a wildcard-consumed segment may name an app data route -> alias-only, never a generic dedup key.
    for (const path of [
      '/oauth/authorize',
      '/auth/invites',
      '/.well-known/jwks.json',
      '/assets/exports',
      '/api/public/invoices',
    ]) {
      assert.equal(isSharedUtilityRoute(path), true, path)
      assert.equal(isSharedUtilityEndpoint(path), false, path)
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), false, path)
    }
    for (const path of [
      '/auth/invites/redeem',
      '/api/login/history',
      '/api/users/me',
      '/api/orders',
    ]) {
      assert.equal(isSharedUtilityRoute(path), false, path)
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), false, path)
    }
    // Resource-instance templates are never generic dedup endpoints.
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
