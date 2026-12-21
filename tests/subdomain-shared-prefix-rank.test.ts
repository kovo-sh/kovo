/**
 * CT candidate capping and Scope Review ranking share ONE structural prefix score (`subdomainPrefixScore`, label depth
 * below the apex, no first-label vocabulary), so a host Scope Review would surface is never dropped by the CT cap
 * before ranking. The declared-surface source tier is an exact `EndpointSource` enum check, never a substring of free-form source text.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  rankAndCapCandidates,
  subdomainPrefixScore,
} from '../src/server/discovery/surface/subdomain-discovery-candidates.ts'
import { rankScopeAssets } from '../src/server/discovery/surface/subdomain-discovery.ts'

const APEX = 'example.com'
/** Letter-only filler (`saa`, `sab`, …): every host has a unique shape, so none of it is collapsed as sprawl. */
const filler = (n: number): string[] =>
  Array.from(
    { length: n },
    (_, i) => `s${String.fromCharCode(97 + Math.floor(i / 26), 97 + (i % 26))}.${APEX}`,
  )

test('100 CT hosts: shallow hosts outrank deeper ones under the 80-host cap, independent of label words', () => {
  const deep = [`graphql.internal.${APEX}`, `console.internal.${APEX}`, `gateway.internal.${APEX}`]
  const hosts = [...deep, ...filler(97)]
  const kept = rankAndCapCandidates(hosts, APEX, 80)
  assert.equal(kept.length, 80)
  for (const h of deep) assert.ok(!kept.includes(h), `${h} ranks below every one-label host`)
  assert.equal(
    subdomainPrefixScore('graphql'),
    subdomainPrefixScore('zz'),
    'no first-label vocabulary',
  )
  assert.ok(subdomainPrefixScore('a') > subdomainPrefixScore('a.b'))
})

test('maxCandidates above 200 is honored (no invented ceiling)', () => {
  const hosts = filler(260)
  assert.equal(rankAndCapCandidates(hosts, APEX, 250).length, 250)
})

test('CT capping order and Scope Review scores agree on the shared prefix score', () => {
  const hosts = [`zz.${APEX}`, `www.${APEX}`, `graphql.${APEX}`, `pr-12.${APEX}`]
  const capped = rankAndCapCandidates(hosts, APEX, 10)
  assert.deepEqual(capped, [`zz.${APEX}`, `www.${APEX}`, `pr-12.${APEX}`, `graphql.${APEX}`])
  const ranked = rankScopeAssets(
    hosts.map(h => ({ origin: `https://${h}`, source: 'subdomain_discovery' })),
    [],
  )
  for (const r of ranked) {
    const prefix = new URL(r.asset.origin).hostname.slice(0, -(APEX.length + 1))
    assert.equal(r.score, subdomainPrefixScore(prefix), r.asset.origin)
  }
  assert.deepEqual(
    ranked.map(r => new URL(r.asset.origin).hostname),
    capped,
  )
})

test('declared-surface source tier is an exact enum member, never a substring of free-form text', () => {
  const ranked = rankScopeAssets(
    [
      { id: 'declared', origin: `https://zz.${APEX}`, source: 'repo_ast' },
      {
        id: 'free-text',
        origin: `https://yy.${APEX}`,
        source: 'noted while reading the github repo',
      },
    ],
    [],
  )
  const score = new Map(ranked.map(r => [r.asset.id, r.score] as const))
  assert.equal(score.get('declared'), 850)
  assert.equal(score.get('free-text'), subdomainPrefixScore('yy'))
})
