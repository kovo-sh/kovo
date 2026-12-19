/**
 * CT candidate capping and Scope Review ranking share ONE prefix score (`subdomainPrefixScore`), so a Tier-1 host Scope
 * Review would surface (`graphql.`, `console.`, `gateway.`) is never dropped by the 80-host CT cap before ranking. The
 * declared-surface source tier is an exact `EndpointSource` enum check, never a substring of free-form source text.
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

test('100 CT hosts: graphql / console / gateway survive the 80-host cap', () => {
  const hosts = [...filler(97), `graphql.${APEX}`, `console.${APEX}`, `gateway.${APEX}`]
  const kept = rankAndCapCandidates(hosts, APEX, 80)
  assert.equal(kept.length, 80)
  for (const h of ['graphql', 'console', 'gateway'])
    assert.ok(kept.includes(`${h}.${APEX}`), `${h}.${APEX} kept`)
})

test('CT capping order and Scope Review scores agree on the shared prefix score', () => {
  const hosts = [`zz.${APEX}`, `www.${APEX}`, `graphql.${APEX}`, `pr-12.${APEX}`]
  const capped = rankAndCapCandidates(hosts, APEX, 10)
  assert.deepEqual(capped, [`graphql.${APEX}`, `www.${APEX}`, `zz.${APEX}`, `pr-12.${APEX}`])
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
