/**
 * Tier-1 `server_page_gate` premises: route exclusivity is a witness fact. A page-denial witness that does not carry an
 * explicit `routeExclusiveVerified: true` never yields a premise (no transport-shape default), and the baseline harvest
 * predicate admits tenant-named arguments only when their VALUE is an attested caller-own scope.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isCleanEmptyQueryGet } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const trpcGet = (proc: string, input: Record<string, unknown>) =>
  `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json: input }))}`

test('tenant-named read arguments are not clean baselines unless the value is an attested own scope', () => {
  for (const key of ['orgId', 'tenant_id', 'workspace', 'account_id']) {
    const ex = { method: 'GET', path: trpcGet('widget.list', { [key]: 'scope-foreign-91' }) }
    assert.equal(isCleanEmptyQueryGet(ex), false, key)
    assert.equal(isCleanEmptyQueryGet(ex, new Set(['scope-own-12'])), false, key)
    assert.equal(isCleanEmptyQueryGet(ex, new Set(['scope-foreign-91'])), true, key)
  }
  assert.equal(isCleanEmptyQueryGet({ method: 'GET', path: trpcGet('widget.list', {}) }), true)
})
