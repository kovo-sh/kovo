/**
 * Subdomain sprawl is detected by repeated structural shape (all-digit segments, 3+ digit runs and 7+ char digit-bearing
 * hex runs normalize to `#`; short digits glued to a name stay literal). A shape seen 2+ times keeps one representative.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  collapseSprawlCandidates,
  rankAndCapCandidates,
  sprawlPatternKey,
} from '../src/server/discovery/surface/subdomain-discovery-candidates.ts'

const APEX = 'example.com'

test('shape tokenization normalizes counter segments, long digit runs and generated hex runs only', () => {
  assert.equal(sprawlPatternKey('pr-12'), 'pr-#')
  assert.equal(sprawlPatternKey('deploy-preview-4821'), 'deploy-preview-#')
  assert.equal(sprawlPatternKey('shard-100'), 'shard-#')
  assert.equal(sprawlPatternKey('web4821'), 'web#')
  assert.equal(sprawlPatternKey('web-3fa9c21'), 'web-#')
  assert.equal(
    sprawlPatternKey('node7.eu-west1'),
    null,
    'short digits glued to a name are not generated',
  )
  assert.equal(sprawlPatternKey('v1.api'), null)
  assert.equal(sprawlPatternKey('cafebabe'), null, 'hex word without a digit is not generated')
  assert.equal(sprawlPatternKey('api'), null)
})

test('a shape seen once is not sprawl; a repeated shape keeps one representative', () => {
  const hosts = [`api2.${APEX}`, `ci-101.${APEX}`, `ci-102.${APEX}`, `ci-103.${APEX}`]
  assert.deepEqual(collapseSprawlCandidates(hosts, APEX), [`api2.${APEX}`, `ci-101.${APEX}`])
})

test('sprawl exceeding the cap never evicts a non-sprawl host', () => {
  const sprawl = [
    ...Array.from({ length: 120 }, (_, i) => `pr-${i + 1}.${APEX}`),
    ...Array.from({ length: 60 }, (_, i) => `build-${(0x1a2b3c4 + i * 977).toString(16)}.${APEX}`),
    ...Array.from({ length: 60 }, (_, i) => `edge-${i}.cdn.${APEX}`),
  ]
  const unique = ['graphql', 'console', 'zz', 'mail', 'v2.api', 'status', 'legacy-portal'].map(
    p => `${p}.${APEX}`,
  )
  const cap = 20
  assert.ok(sprawl.length > cap)
  const kept = rankAndCapCandidates([...sprawl, ...unique], APEX, cap)
  for (const host of unique) assert.ok(kept.includes(host), `${host} survives`)
  const shapes = kept.map(h => sprawlPatternKey(h.slice(0, -(APEX.length + 1))))
  for (const shape of ['pr-#', 'build-#', 'edge-#.cdn'])
    assert.equal(shapes.filter(s => s === shape).length, 1, `${shape} keeps one representative`)
  assert.equal(kept.length, unique.length + 3)
})

test('ranking collapses repeated shapes and preserves singleton shapes under the cap', () => {
  const hosts = [`pr-12.${APEX}`, `pr-2.${APEX}`, `api2.${APEX}`, `www.${APEX}`]
  assert.deepEqual(rankAndCapCandidates(hosts, APEX, 80), [
    `www.${APEX}`,
    `api2.${APEX}`,
    `pr-2.${APEX}`,
  ])
})

test('short-number service names keep distinct shapes; counter sprawl still collapses', () => {
  const services = ['app1', 'app2', 'ns1', 'ns2', 'v1.api', 'v2.api', 'node7', 'node8'].map(
    p => `${p}.${APEX}`,
  )
  const sprawl = Array.from({ length: 25 }, (_, i) => `pr-${i + 1}.${APEX}`)
  const kept = rankAndCapCandidates([...services, ...sprawl], APEX, 80)
  for (const host of services) assert.ok(kept.includes(host), `${host} survives`)
  assert.equal(kept.filter(h => h.startsWith('pr-')).length, 1, 'pr-* sprawl collapses to 1')
  assert.equal(kept.length, services.length + 1)
})
