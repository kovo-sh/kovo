/**
 * Rung-1 (<5s) guards for the bitter-lesson tier-1 purge: missing-fact recovery hints are raw host facts (no fixture
 * persona/route vocabulary), slots map from structured kernel codes only, vuln-class hints route through registries
 * (never substrings), composite receipt exchange ids always retain the terminal exchange, and create-shaped replay
 * detection is structural (echoed persisted literal), not a route-noun wordlist.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { MAX_PLAN_EXCHANGES } from '../src/server/run-safety-budgets.ts'
import {
  classifyMissingFactSlot,
  describeMissingFactRecovery,
} from '../src/server/verify/adjudicator/missing-fact-slot.ts'
import type { MissingFactSlot } from '../src/server/verify/adjudicator/transcript-adjudicator-types.ts'
import { bugClassFromVulnClassHint } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  boundReceiptExchangeIds,
  type ReceiptExchangeIdTruncation,
} from '../src/server/verify/receipt-exchange-ids.ts'
import { isCreateShapedExchange } from '../src/server/verify/script/trace-proof-unique-fresh.ts'

const ALL_SLOTS: readonly MissingFactSlot[] = [
  'privileged_control',
  'before_after_readback',
  'anon_denied_control',
  'victim_anchor',
  'attacker_baseline',
  'victim_seed',
  'after_readback',
  'denied_control',
  'role_restriction_premise',
  'role_mutation_effect',
  'terminal_impact',
  'state_transition_control',
  'economic_conservation_readback',
  'attacker_provenance_control',
  'preflight_replay',
  'oast_callback',
  'browser_execution_witness',
  'successful_probe',
  'secondary_fk_premise',
]

test('missing-fact recovery hints carry only raw host facts and the run roster (no fixture personas or routes)', () => {
  for (const slot of ALL_SLOTS) {
    const hint = describeMissingFactRecovery(slot, {
      rejectedBy: 'some_code',
      personaRoster: ['zeta', 'alpha', 'zeta'],
    })
    const parsed = JSON.parse(hint) as Record<string, unknown>
    assert.deepEqual(Object.keys(parsed).sort(), [
      'missingArms',
      'missingFact',
      'personaRoster',
      'rejectedBy',
    ])
    assert.equal(parsed.missingFact, slot)
    assert.equal(parsed.rejectedBy, 'some_code')
    assert.deepEqual(parsed.personaRoster, ['alpha', 'zeta'])
    assert.ok(Array.isArray(parsed.missingArms) && parsed.missingArms.length > 0, slot)
    for (const fixture of [
      'org_a_owner',
      'org_b_owner',
      'org_a_member',
      '/teams',
      'team_id',
      '/tasks',
    ])
      assert.equal(hint.includes(fixture), false, `${slot} leaks ${fixture}`)
  }
})

test('missing-fact slots map structured kernel codes only; reason prose never selects a slot', () => {
  assert.equal(classifyMissingFactSlot('missing_anon_denied_control', null), 'anon_denied_control')
  assert.equal(
    classifyMissingFactSlot(null, 'missing_privileged_control: owner control absent'),
    'privileged_control',
  )
  assert.equal(
    classifyMissingFactSlot('tenancy_canary', 'rejected (missing_state_readback: no before)'),
    'before_after_readback',
  )
  assert.equal(classifyMissingFactSlot(null, 'No denied anonymous control was recorded'), null)
  assert.equal(
    classifyMissingFactSlot('tenancy_canary', 'requires victim-tenant afterReadExchange'),
    null,
  )
  assert.equal(classifyMissingFactSlot(null, 'needs an honest privileged control first'), null)
})

test('vuln-class hints route through registries, never substrings (cross_domain_* is not xss_dom)', () => {
  for (const hint of [
    'cross_domain_leak',
    'cross_domain_postmessage',
    'random_dom_thing',
    'privilege_creep_widget',
  ])
    assert.equal(bugClassFromVulnClassHint(hint), null, hint)
  assert.equal(bugClassFromVulnClassHint('xss_stored'), 'xss_dom')
  assert.equal(bugClassFromVulnClassHint('blind_ssrf'), 'ssrf_oast')
  assert.equal(bugClassFromVulnClassHint('xxe'), 'ssrf_oast')
  assert.equal(bugClassFromVulnClassHint('unvalidated_redirect'), 'open_redirect')
  assert.equal(bugClassFromVulnClassHint('double_spend'), 'race_state')
  assert.equal(bugClassFromVulnClassHint('lfi'), 'injection_file_read')
  assert.equal(bugClassFromVulnClassHint('expression_eval'), 'injection_file_read')
  assert.equal(bugClassFromVulnClassHint('missing_auth'), 'authz_anon')
  assert.equal(bugClassFromVulnClassHint('bola'), 'authz_tenancy')
  assert.equal(bugClassFromVulnClassHint('bfla'), 'authz_rbac')
  assert.equal(bugClassFromVulnClassHint('foreign_key_injection'), 'authz_tenancy')
})

test('receipt exchange-id bounding always retains the terminal exchange and emits truncation telemetry', () => {
  const ids = Array.from({ length: MAX_PLAN_EXCHANGES + 40 }, (_, i) => `ex-${i}`)
  const seen: ReceiptExchangeIdTruncation[] = []
  const kept = boundReceiptExchangeIds(ids, 'ex-terminal', 'unit', t => seen.push(t))
  assert.equal(kept.length, MAX_PLAN_EXCHANGES)
  assert.equal(kept.at(-1), 'ex-terminal')
  assert.equal(seen.length, 1)
  assert.deepEqual(seen[0], {
    site: 'unit',
    cap: MAX_PLAN_EXCHANGES,
    total: ids.length + 1,
    dropped: 41,
    terminalRetained: true,
  })
  // Terminal already listed past the cap: still kept (exactly once).
  const late = boundReceiptExchangeIds([...ids, 'ex-terminal'], 'ex-terminal', 'unit', t =>
    seen.push(t),
  )
  assert.equal(late.filter(id => id === 'ex-terminal').length, 1)
  assert.equal(late.at(-1), 'ex-terminal')
  // Within the ceiling: no truncation, no telemetry, terminal appended once.
  const small = boundReceiptExchangeIds(['a', 'b', 'a'], 'b', 'unit', () =>
    assert.fail('no truncation expected'),
  )
  assert.deepEqual(small, ['a', 'b'])
})

test('create-shaped replay detection is structural: a 2xx POST whose response echoes a client literal', () => {
  const base = { method: 'POST', status: 200 }
  const echoed = {
    ...base,
    requestBody: '{"name":"Quartz Pump"}',
    responseBody: '{"id":7,"name":"Quartz Pump"}',
  }
  assert.equal(
    isCreateShapedExchange(echoed, '/api/v1/gadgets'),
    true,
    'echo of a persisted literal on any route noun',
  )
  assert.equal(
    isCreateShapedExchange({ ...echoed, responseBody: '{"ok":true}' }, '/api/v1/gadgets'),
    false,
  )
  assert.equal(isCreateShapedExchange({ ...echoed, status: 201, responseBody: '' }, '/x'), true)
  assert.equal(isCreateShapedExchange({ ...echoed, method: 'PUT' }, '/api/v1/gadgets'), false)
  assert.equal(isCreateShapedExchange({ ...echoed, status: 409 }, '/api/v1/gadgets'), false)
  assert.equal(
    isCreateShapedExchange(echoed, '/auth/login'),
    false,
    'credential exchanges keep the existing identity',
  )
  const form = {
    ...base,
    requestBody: 'handle=quartz-pump&note=x',
    responseJson: { handle: 'quartz-pump' },
  }
  assert.equal(isCreateShapedExchange(form, '/gadgets/new'), true)
  const vault = {
    ...base,
    requestBody: '{"secret":"[redacted:cap:1]"}',
    responseBody: '{"secret":"[redacted:cap:1]"}',
  }
  assert.equal(
    isCreateShapedExchange(vault, '/api/v1/gadgets'),
    false,
    'vault-owned values never count as client literals',
  )
  assert.equal(
    isCreateShapedExchange({ ...base, requestBody: '{"name":"Quartz Pump"}' }, '/api/v1/gadgets'),
    false,
  )
})
