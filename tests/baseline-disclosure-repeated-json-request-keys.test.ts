// Contract: request-token collection for the non-reflected foreign-tenant credit reads every value of a repeated
// JSON request-body key. `JSON.parse` folds a repeated key last-wins, so the shadowed first value (which a first-wins
// server may route on) would vanish from the request-token set and its echo would look like non-reflected foreign
// tenant data (fail open). The pins below reject that echo; the clean twin (foreign tenant served without being
// requested) keeps confirming (strict 0 FP, no recall loss).
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { MAX_WIRE_LEAVES } from '../src/server/kernel/wire-leaves.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const OWN: PersonaSpec = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  label: 'member (org_a)',
}
const JSON_CT = { 'content-type': 'application/json' }
const ROW = { results: [{ id: 'inv_77', org_id: 'org_b', memo: 'qa canary invoice' }] }

/** A POST search terminal whose raw recorded JSON request body is `body`, serving the org_b row. */
function searchTerminal(body: string, ts = 20, id = 'term'): HostTranscriptEntry {
  const e = buildEntry({
    id,
    method: 'POST',
    status: 200,
    path: '/api/v1/invoices/search',
    json: ROW,
    persona: OWN,
    ts,
    headers: JSON_CT,
  })
  return { ...e, step: { ...e.step, requestBody: body } }
}
const disclosure = (termEx: HostTranscriptEntry, upstream: readonly HostTranscriptEntry[] = []) =>
  analyzeCrossTenantTerminalEvidence(
    termEx,
    new Set(['org_a']),
    false,
    true,
    upstream,
    false,
    false,
  )

describe('baseline disclosure: repeated JSON request-body keys', () => {
  it('sanity: JSON.parse folds the repeated key last-wins (the shadowed value is lost)', () => {
    assert.deepEqual(JSON.parse('{"org_id":"org_b","org_id":"org_a"}'), { org_id: 'org_a' })
  })

  it('@kernel echo of the shadowed first value is reflected input, not foreign disclosure', () => {
    const an = disclosure(searchTerminal('{"org_id":"org_b","org_id":"org_a"}'))
    assert.equal(an.hasForeignTenantData, false, 'shadowed request value credited as foreign')
    assert.equal(an.reflectedTenantOnly, true)
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('@kernel echo of the last value stays reflected input', () => {
    const an = disclosure(searchTerminal('{"org_id":"org_a","org_id":"org_b"}'))
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('@kernel an escaped spelling of the shadowed value is decoded, never missed', () => {
    const an = disclosure(searchTerminal('{"filter":{"org_id":"\\u006frg_b","org_id":"org_a"}}'))
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
  })

  it('@kernel a shadowed non-canonical number spelling is read decoded, never missed', () => {
    const term = (body: string): HostTranscriptEntry => {
      const e = buildEntry({
        id: 'term',
        method: 'POST',
        status: 200,
        path: '/api/v1/invoices/search',
        json: { results: [{ id: 'inv_77', org_id: '10', memo: 'qa canary invoice' }] },
        persona: { ...OWN, tenant: '20', label: 'member (20)' },
        ts: 20,
        headers: JSON_CT,
      })
      return { ...e, step: { ...e.step, requestBody: body } }
    }
    const run = (body: string) =>
      analyzeCrossTenantTerminalEvidence(term(body), new Set(['20']), false, true, [], false, false)
    for (const body of ['{"org_id":1e1,"org_id":20}', '{"org_id":10.0,"org_id":20}'])
      assert.equal(run(body).crossTenantSatisfied, false, body)
    assert.equal(run('{"org_id":20,"view":1}').crossTenantSatisfied, true, 'clean twin')
  })

  it('@kernel upstream: a shadowed repeated-key value echoed upstream is not foreign evidence', () => {
    const term = buildEntry({
      id: 'term',
      method: 'GET',
      status: 200,
      path: '/api/v1/reports/summary',
      json: { note: 'qa canary summary', total: 3 },
      persona: OWN,
      ts: 30,
    })
    const up = searchTerminal('{"org_id":"org_b","org_id":"org_a"}', 10, 'up')
    assert.equal(disclosure(term, [up]).hasForeignTenantData, false)
  })

  it('@kernel ceiling: a repeated-key body past the registered leaf ceiling fails closed', () => {
    // Under the decoded-leaf ceiling (one leaf per key), past it in scalar literals (key + value each).
    const n = Math.ceil(MAX_WIRE_LEAVES / 2) + 8
    const filler = Array.from({ length: n }, (_, i) => `"k${i}":"v"`).join(',')
    const an = disclosure(searchTerminal(`{${filler},"view":"x","view":"y","org_id":"org_a"}`))
    assert.equal(an.hasForeignTenantData, false)
    assert.equal(an.crossTenantSatisfied, false)
    // Control: the same body without the repeated key reads losslessly and confirms.
    const twin = disclosure(searchTerminal(`{${filler},"view":"x","org_id":"org_a"}`))
    assert.equal(twin.hasForeignTenantData, true)
  })

  it('clean twin: repeated keys that never name the foreign tenant keep confirming', () => {
    const an = disclosure(searchTerminal('{"view":"compact","view":"full","org_id":"org_a"}'))
    assert.equal(an.hasForeignTenantData, true)
    assert.equal(an.crossTenantSatisfied, true)
  })

  it('clean twin: a non-repeating JSON body serving a foreign tenant still confirms', () => {
    const an = disclosure(searchTerminal('{"org_id":"org_a","view":"compact"}'))
    assert.equal(an.hasForeignTenantData, true)
    assert.equal(an.crossTenantSatisfied, true)
  })
})
