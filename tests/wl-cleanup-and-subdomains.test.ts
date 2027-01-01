import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  apexDomainOfHost,
  autoAdmitAnchorForOrigin,
  classifyThirdPartyCname,
  isMultiTenantSaasHost,
} from '../src/server/discovery/surface/subdomain-discovery-hosts.ts'
import { isMultiTenantPublicSuffix } from '../src/server/public-suffix.ts'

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
