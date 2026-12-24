import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { tenantTagForRun } from '../src/server/core/scope/policy.ts'
import { cleanupStagedEntities } from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  apexDomainOfHost,
  autoAdmitAnchorForOrigin,
  classifyThirdPartyCname,
  isMultiTenantSaasHost,
} from '../src/server/discovery/surface/subdomain-discovery-hosts.ts'
import { isMultiTenantPublicSuffix } from '../src/server/public-suffix.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const origin = 'https://staging.example.com'
const runId = 'run-wl-cleanup-1'
const publicAddress = { address: '93.184.216.34', family: 4 as const }

function stagingGrant(): Grant {
  const scopePolicy: ScopePolicy = {
    mode: 'staging_isolated',
    targetOrigins: [origin],
    routeDenylist: [],
    tenantTag: tenantTagForRun(runId),
    runId,
  }
  return { tier: 3, canRead: value => value === origin, scopePolicy, audit: () => {} }
}

function recordingBroker(calls: Array<{ method: string; url: string }>): RequestBroker {
  return new SealedRunBroker({
    resolve: async () => [publicAddress],
    transport: async (url: URL, _address, _signal, options) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"removed":3}' }
    },
  })
}

describe('staging teardown is operator-declared only', () => {
  test('a discovered POST /admin/jobs/cleanup route never triggers an unsolicited cleanup POST', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const events: Array<{ kind: string; data: Record<string, unknown> }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
      log: (kind, _message, data) => events.push({ kind, data: data ?? {} }),
    })
    assert.equal(removed, 0)
    assert.deepEqual(calls, [], 'no request may be sent without a declared hook')
    assert.deepEqual(
      events.map(event => event.kind),
      ['staging.cleanup_skipped'],
    )
  })

  test('malformed declared hooks fail closed instead of being rewritten', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [
        { origin, path: 'admin/jobs/cleanup' },
        { origin, path: '/teardown?all=1' },
        { origin: '', path: '/teardown' },
      ],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
    })
    assert.equal(removed, 0)
    assert.deepEqual(calls, [])
  })

  test('only the declared hook is invoked, run-scoped by query parameter', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [{ origin, path: '/__operator__/teardown' }],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
    })
    assert.equal(removed, 3)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.method, 'POST')
    const url = new URL(calls[0]!.url)
    assert.equal(url.pathname, '/__operator__/teardown')
    assert.equal(url.searchParams.get('runId'), runId)
  })
})

describe('subdomain shared-tenant classification uses one PSL-backed predicate', () => {
  const pslPrivateTenants = [
    'acme.myshopify.com',
    'acme.notion.site',
    'acme.github.io',
    'my-app.vercel.app',
  ]

  test('PSL private-section tenants are shared tenants everywhere', () => {
    for (const host of pslPrivateTenants) {
      assert.equal(isMultiTenantSaasHost(host), true, host)
      assert.equal(apexDomainOfHost(host), null, `${host} must not widen to a vendor apex`)
      assert.equal(
        autoAdmitAnchorForOrigin(`https://${host}`),
        null,
        `${host} must not anchor auto-admission`,
      )
    }
    for (const host of pslPrivateTenants) {
      assert.equal(isMultiTenantPublicSuffix(host), true, host)
    }
  })

  test('non-PSL vendor tenants carry no wordlist verdict and anchor strictly at the tenant host', () => {
    // Widening refusal for these is the RFC 4592 wildcard probe of the apex (discovery-time DNS fact).
    assert.equal(isMultiTenantSaasHost('acme.example-saas.test'), false)
    assert.equal(
      autoAdmitAnchorForOrigin('https://acme.example-saas.example'),
      'acme.example-saas.example',
    )
    const crossApex = classifyThirdPartyCname(['acme.example-saas.test'], 'help.acme.co.uk')
    assert.equal(crossApex.thirdParty, true)
    assert.equal(crossApex.matchedVendor, 'example-saas.test')
  })

  test('first-party registrable domains, including multi-label ICANN suffixes, stay first-party', () => {
    assert.equal(isMultiTenantSaasHost('api.acme.co.uk'), false)
    assert.equal(apexDomainOfHost('api.acme.co.uk'), 'acme.co.uk')
    assert.equal(apexDomainOfHost('app.acme.example'), 'acme.example')
    assert.equal(autoAdmitAnchorForOrigin('https://www.acme.example'), 'acme.example')
    assert.equal(classifyThirdPartyCname(['lb.acme.co.uk'], 'api.acme.co.uk').thirdParty, false)
  })

  test('PSL-delegated vendors classify third-party from the PSL alone', () => {
    const shop = classifyThirdPartyCname(['shops.myshopify.com'], 'store.acme.example')
    assert.equal(shop.thirdParty, true)
    assert.equal(shop.matchedVendor, 'myshopify.com')
  })

  test('a sibling tenant under the same PSL private suffix is never same-owner', () => {
    const sibling = classifyThirdPartyCname(['other-tenant.github.io'], 'acme.github.io')
    assert.equal(sibling.thirdParty, true)
    assert.equal(sibling.cnameTarget, 'other-tenant.github.io')
  })
})
