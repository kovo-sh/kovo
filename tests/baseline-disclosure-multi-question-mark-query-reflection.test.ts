// Contract: request-supplied query values are stripped from tenant markers however the query string is spelled. A
// query containing a second literal `?` (`?a=1?x=y&tenant_id=org_b`) still carries `tenant_id=org_b` as its own
// parameter for WHATWG/qs parsers, so a terminal that echoes it back reflects request input and is never
// positive foreign-tenant evidence (0 FP). The clean twin (foreign tenant served without being requested) confirms.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { MAX_WIRE_LEAVES } from '../src/server/kernel/wire-leaves.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const OWN: PersonaSpec = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  label: 'member (org_a)',
}
const ATTACKER_TENANTS = new Set(['org_a'])

const echoEntry = (id: string, path: string, json: unknown, ts = 20) =>
  buildEntry({ id, method: 'GET', status: 200, path, json, persona: OWN, ts })

const analyzeTerminal = (path: string, json: unknown) =>
  analyzeCrossTenantTerminalEvidence(
    echoEntry('term', path, json),
    ATTACKER_TENANTS,
    false,
    true,
    [],
    false,
    false,
  )

const analyzeUpstream = (upstreamPath: string, upstreamJson: unknown) =>
  analyzeCrossTenantTerminalEvidence(
    echoEntry('term', '/api/v1/reports/summary', { note: 'qa canary summary', total: 3 }, 30),
    ATTACKER_TENANTS,
    false,
    true,
    [echoEntry('up', upstreamPath, upstreamJson, 10)],
    false,
    false,
  )

const ECHO = { tenant_id: 'org_b', note: 'qa canary echo of request filter' }

describe('baseline disclosure: multi-? query reflection', () => {
  it('sanity: standard parsers read the parameter after a second ? as its own key', () => {
    const u = new URL('http://127.0.0.1/api/v1/reports?a=1?x=y&tenant_id=org_b')
    assert.equal(u.searchParams.get('tenant_id'), 'org_b')
  })

  it('control: single-? reflected tenant query is vetoed (passes on HEAD)', () => {
    const an = analyzeTerminal('/api/v1/reports?tenant_id=org_b', ECHO)
    assert.equal(an.reflectedTenantOnly, true)
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('terminal: tenant reflected from a parameter after a second ? is not foreign evidence', () => {
    const an = analyzeTerminal('/api/v1/reports?a=1?x=y&tenant_id=org_b', ECHO)
    assert.equal(
      an.hasForeignTenantData,
      false,
      'reflected query value counted as foreign tenant data',
    )
    assert.equal(an.reflectedTenantOnly, true)
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('upstream: tenant reflected from a parameter after a second ? is not foreign evidence', () => {
    const an = analyzeUpstream('/api/v1/reports?a=1?x=y&tenant_id=org_b', ECHO)
    assert.equal(
      an.hasForeignTenantData,
      false,
      'reflected upstream query value counted as foreign',
    )
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('clean twin: foreign tenant served without being requested still confirms', () => {
    assert.equal(
      analyzeTerminal('/api/v1/reports?a=1?x=y&limit=10', ECHO).crossTenantSatisfied,
      true,
    )
    assert.equal(
      analyzeUpstream('/api/v1/reports?a=1?x=y&limit=10', ECHO).hasForeignTenantData,
      true,
    )
  })

  it('repeated keys: every value of a repeated query key is request input', () => {
    const an = analyzeTerminal('/api/v1/reports?tenant_id=org_a&tenant_id=org_b', ECHO)
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
  })

  for (const [name, path] of [
    ['`;` query separator', '/api/v1/reports?view=compact;tenant_id=org_b'],
    ['raw `#` inside the query', '/api/v1/reports?view=compact#&tenant_id=org_b'],
    ['path matrix parameter', '/api/v1/reports;tenant_id=org_b'],
    ['bracket-nested query key', '/api/v1/reports?view=compact&scope[org_b]=1'],
    [
      'value ending at a later `?` (pre-BH108 token kept)',
      '/api/v1/reports?tenant_id=org_b?view=compact',
    ],
  ] as const) {
    it(`parser views: tenant reflected via a ${name} is not foreign evidence`, () => {
      const an = analyzeTerminal(path, ECHO)
      assert.equal(an.hasForeignTenantData, false)
      assert.equal(an.crossTenantSatisfied, false)
    })
  }

  it('ceiling: a query past the registered leaf ceiling fails closed (no positive foreign evidence)', () => {
    const filler = Array.from({ length: MAX_WIRE_LEAVES }, (_, i) => `f${i}=v`).join('&')
    const an = analyzeTerminal(`/api/v1/reports?${filler}&tenant_id=org_b`, ECHO)
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
  })
})
