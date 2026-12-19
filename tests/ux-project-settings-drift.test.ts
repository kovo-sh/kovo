import assert from 'node:assert/strict'
import test from 'node:test'
import { accessPolicyFileSizeError, maxAccessPolicyBytes } from '../src/access-policy.ts'
import { formatAssetSource } from '../src/components/project/types.ts'
import { isDiscoveredSubdomainSource } from '../src/shared/subdomain-source.ts'

test('Inventory Source label shares the server subdomain-provenance predicate', () => {
  for (const source of [
    'subdomain_discovery',
    'phase0_ct_discovery',
    'phase0_subdomain_discovery',
  ]) {
    assert.equal(isDiscoveredSubdomainSource(source), true, source)
    assert.equal(formatAssetSource(source), 'Subdomain discovery', source)
  }
  assert.equal(formatAssetSource('Project seed'), 'Seed')
  assert.equal(formatAssetSource('Manual entry'), 'Manual')
  assert.equal(formatAssetSource('  '), 'Unknown')
  assert.equal(formatAssetSource('dns_zone_import'), 'dns_zone_import')
})

test('access-policy import copy derives its size cap instead of a stale literal', () => {
  assert.equal(maxAccessPolicyBytes, 512 * 1024)
  assert.equal(accessPolicyFileSizeError, 'Choose a JSON file up to 512 KiB.')
})
