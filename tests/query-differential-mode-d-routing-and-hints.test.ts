/**
 * query_differential (SQLi / NoSQLi boolean pair): a vulnClass-less `ctx.prove.booleanDiff` / `timingDiff` script
 * routes to its custody oracle. Hermetic (pure functions), < 1s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { scriptProveVulnClass } from '../src/server/engine/tools/verify-finding-script-hint.ts'

describe('verify_finding Mode D surface for host-minted non-AuthZ oracles', () => {
  it('routes vulnClass-less booleanDiff / timingDiff scripts to their custody oracle', () => {
    const wrap = (body: string): string => `export default async function (ctx) { ${body} }`
    assert.equal(
      scriptProveVulnClass(wrap("await ctx.prove.booleanDiff({ method: 'POST', path: '/x' })")),
      'sqli_boolean',
    )
    assert.equal(
      scriptProveVulnClass(wrap("await ctx.prove.timingDiff({ control: '/a', variant: '/b' })")),
      'blind_time_sqli',
    )
    assert.equal(
      scriptProveVulnClass(
        wrap("await ctx.prove.booleanDiff({ control: '/a', variant: '/b', mode: 'timing' })"),
      ),
      'blind_time_sqli',
    )
    assert.equal(
      scriptProveVulnClass(
        wrap("await ctx.prove.booleanDiff({ vulnClass: 'nosqli', path: '/x' })"),
      ),
      'nosqli',
      'an explicit vulnClass still wins',
    )
    assert.equal(scriptProveVulnClass(wrap("await ctx.prove.injection({ path: '/x' })")), 'ssti')
    assert.equal(scriptProveVulnClass(wrap("await ctx.http.get('/x')")), undefined)
  })
})
