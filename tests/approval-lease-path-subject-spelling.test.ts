/**
 * Host-wide and prefix approval leases never cover a high-risk route subject, whatever its spelling: separated
 * (`web-hooks`, `web_hooks`, `api-keys`), camel (`webHooks`, `apiKeys`), or versioned (`oauth2`) segments read as the
 * same subject as the canonical `webhooks` / `apikeys` / `oauth`, while benign routes stay lease-eligible.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateClientApprovalLeaseEligibility,
  isHighRiskOrExternalMutationPath,
} from '../src/domain/approval.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const CANONICAL = ['/api/webhooks', '/api/apikeys', '/oauth/clients']
const RESPELLED = [
  '/api/web-hooks',
  '/api/web_hooks',
  '/api/webHooks',
  '/api/apiKeys',
  '/api/api-keys',
  '/oauth2/clients',
]
const BENIGN = [
  '/api/projects/notes',
  '/_actions/redeemReferralAwardAction',
  '/api/items/42',
  '/api/profile',
]

for (const path of [...CANONICAL, ...RESPELLED]) {
  test(`high-risk subject spelling ${path} is excluded from broad approval leases`, () => {
    assert.equal(isHighRiskOrExternalMutationPath(path), true)
    for (const scope of ['host_nondestructive', 'prefix'] as const) {
      const verdict = evaluateClientApprovalLeaseEligibility({
        scope,
        method: 'POST',
        pathAndQuery: `${path}/item-a`,
        riskLevel: 'medium',
      })
      assert.equal(verdict.eligible, false, `${scope} lease must not cover ${path}`)
    }
  })
}

for (const path of BENIGN) {
  test(`benign route ${path} stays approval-lease eligible`, () => {
    assert.equal(isHighRiskOrExternalMutationPath(path), false)
    const verdict = evaluateClientApprovalLeaseEligibility({
      scope: 'host_nondestructive',
      method: 'POST',
      pathAndQuery: path,
      riskLevel: 'medium',
    })
    assert.equal(verdict.eligible, true)
  })
}

for (const leaseScope of ['host_nondestructive', 'prefix'] as const) {
  test(`a stored ${leaseScope} lease never authorizes a path with a malformed %`, t => {
    const { store } = realRunStore(fn => t.after(fn), {
      runs: [{ id: 'run-a', environmentMode: 'staging_isolated' }],
    })
    const origin = 'https://app-a.test'
    store.grantApprovalLease(store.run('run-a'), {
      ...{ origin, method: 'POST', leaseScope },
      ...{ pathAndQuery: '/api/v1/**', source: 'operator_explicit' },
    })
    const authorizes = (path: string) => store.leaseAuthorizes('run-a', origin, 'POST', path)
    assert.equal(authorizes('/api/v1/notes'), true)
    assert.equal(authorizes('/api/v1/caf%C3%A9'), true)
    const refused = [
      '/api/v1/%61dmin',
      '/api/v1/%61dmin/%zz',
      '/api/v1/%64elete/%',
      '/api/v1/x/%ff',
    ]
    for (const path of refused) assert.equal(authorizes(path), false, path)
  })
}
