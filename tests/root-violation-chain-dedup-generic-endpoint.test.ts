/**
 * Chain / root-violation dedup drops "generic" hops from its keys, so the generic-endpoint predicate must cover
 * only exact shared auth/session/health endpoints. Data-bearing trees the transparent-proxy alias predicate treats
 * as utility (`/public/**`, `/static/**`, root, status) must stay distinct dedup keys.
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

describe('root-violation chain dedup: generic endpoints are exact shared auth routes only', () => {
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

  test('dedup predicate is narrower than the transparent-proxy alias predicate', () => {
    for (const path of [
      '/api/public/invoices/:id',
      '/static/reports/:id',
      '/assets/exports',
      '/.well-known/jwks.json',
      '/',
      '/api/status',
      '/oauth/authorize',
    ]) {
      assert.equal(isSharedUtilityRoute(path), true, path)
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), false, path)
    }
    for (const path of [
      '/auth/token',
      '/oauth/token',
      '/api/v1/me',
      '/v2/healthz',
      '/auth',
      '/auth/callback/',
      '/API/SESSION',
    ]) {
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), true, path)
    }
    for (const path of [
      '/auth/invites/redeem',
      '/api/login/history',
      '/api/users/me',
      '/api',
      '//login',
      'GET /login',
    ]) {
      assert.equal(isGenericSharedAuthOrUtilityEndpoint(path), false, path)
    }
  })
})
