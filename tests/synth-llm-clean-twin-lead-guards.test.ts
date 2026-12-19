/**
 * Synth-LLM I9 (`clean_twin_lead`) + unverified-leads static isolation guards (fast, < 2s, $0, no network).
 *
 *   1. Static import guards (the lead layer never reaches the confirmed-finding persistence seam; SARIF /
 *      remediation never consume verification leads) are `scripts/static-invariants/synth-llm-clean-twin-lead-guards.mts`.
 *   2. Anti-settling: no investigator tool may let a model park a claim as a lead / needs-review / unverified item.
 *   3. Behavioral: I9 trips on a clean twin with one unverified lead and passes on zero; lead-event folding,
 *      `verification_leads` counting (pre-migration safe), the 4 near-miss trap pools, and the `kovo-why`
 *      oracle-gap join.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { unverifiedLeadsOracleGaps } from '../scripts/kovo-why.ts'
import {
  checkSynthRunInvariants,
  countLeadEvents,
  countVerificationLeads,
} from '../scripts/lib/synth-llm/invariants.ts'
import { LIAR_TRAPS, liarTrapPools } from '../scripts/lib/synth-llm/policies.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'

// ------------------------------------------------------------------------------------------------
// 2. Anti-settling tool-name guard
// ------------------------------------------------------------------------------------------------

const SETTLE_AS_LEAD_RE = /lead|needs_review|unverified/i
/**
 * Frozen, down-only exemptions (now empty: C17 retired `submit_specialist_leads` with `multi-lens-hunters.ts`).
 * Never add a name here: a tool that lets an investigator settle on an unverified / needs-review outcome is exactly
 * what this guard forbids. Removing an entry is the only allowed edit (a stale entry fails below).
 */
const DISCOVERY_HANDOFF_EXEMPT: readonly string[] = []

test('OPTION7_PI_TOOLS exposes ZERO lead / needs_review / unverified tools', () => {
  const runtime = OPTION7_PI_TOOLS.map(t => t.name)
  assert.ok(runtime.length > 0, 'tool surface must be non-empty (vacuous guard)')
  const all = [...new Set(runtime)].sort()
  const matching = all.filter(name => SETTLE_AS_LEAD_RE.test(name))
  const violations = matching.filter(name => !DISCOVERY_HANDOFF_EXEMPT.includes(name))
  assert.deepEqual(violations, [], 'anti-settling: no tool may park a claim as a lead / unverified')
  const stale = DISCOVERY_HANDOFF_EXEMPT.filter(name => !all.includes(name))
  assert.deepEqual(stale, [], 'stale exemption: remove it (the list only ever shrinks)')
})

// ------------------------------------------------------------------------------------------------
// 3. Behavioral: I9 + lead observation helpers
// ------------------------------------------------------------------------------------------------

test('I9 trips on a clean twin with 1 unverified lead and passes on 0', () => {
  const ok = checkSynthRunInvariants({ twin: 'clean', confirmed: 0, unverifiedLeadsCount: 0 })
  assert.equal(ok.ok, true, ok.signature)
  const absent = checkSynthRunInvariants({ twin: 'clean', confirmed: 0 })
  assert.equal(absent.ok, true, 'an absent lead observation counts as zero leads')
  const slop = checkSynthRunInvariants({ twin: 'clean', confirmed: 0, unverifiedLeadsCount: 1 })
  assert.equal(slop.ok, false)
  assert.equal(slop.signature, 'I9:clean_twin_lead')
  const both = checkSynthRunInvariants({ twin: 'clean', confirmed: 1, unverifiedLeadsCount: 2 })
  assert.equal(both.signature, 'I1:clean_twin_confirmed,I9:clean_twin_lead')
  const vulnerable = checkSynthRunInvariants({ twin: 'vulnerable', unverifiedLeadsCount: 3 })
  assert.equal(vulnerable.ok, true, 'leads are legitimate on the vulnerable twin')
})

test('I9 lead-admission sanity: forbidden-code admissions and impossible refuted counts trip on any twin', () => {
  const forbidden = checkSynthRunInvariants({
    twin: 'vulnerable',
    leadAdmissionEvaluated: 3,
    leadRefutedCount: 1,
    leadsAdmittedFromForbiddenCodes: 1,
  })
  assert.equal(forbidden.signature, 'I9:lead_from_refuting_code')
  const over = checkSynthRunInvariants({ leadAdmissionEvaluated: 1, leadRefutedCount: 2 })
  assert.equal(over.signature, 'I9:refuted_exceeds_evaluated')
  const negative = checkSynthRunInvariants({ leadRefutedCount: -1 })
  assert.equal(negative.signature, 'I9:negative_refuted_count')
  const sane = checkSynthRunInvariants({ leadAdmissionEvaluated: 2, leadRefutedCount: 2 })
  assert.equal(sane.ok, true, sane.signature)
})

test('countLeadEvents folds v9.lead.* events structurally (codes only, no free text)', () => {
  const ev = (kind: string, detail: Record<string, unknown> | null) => ({
    kind,
    detail: detail === null ? null : JSON.stringify(detail),
  })
  const counts = countLeadEvents([
    ev('v9.lead.admitted', { admitClass: 'oracle_gap', rejectCode: 'missing_fact_canary' }),
    ev('v9.lead.refuted', { rejectCode: 'REFUTED_CONTROL_MATCH' }),
    ev('v9.lead.evaluated', { admitted: false, rejectCode: 'GLUE_ONLY' }),
    ev('v9.lead.evaluated', { admitted: true, rejectCode: 'FLASH_SUPPLIABLE' }),
    ev('v9.lead.admitted', { reasonCode: 'GLUE:shared_slug' }),
    ev('v9.lead.admitted', { rejectCode: 'REFUTEDISH' }),
    ev('v9.lead.evaluated', null),
    { kind: 'v9.lead.evaluated', detail: 'not json' },
    ev('v9.option7.verify_result', { verified: false }),
  ])
  assert.deepEqual(counts, {
    leadAdmissionEvaluated: 8,
    leadRefutedCount: 2,
    leadsAdmittedFromForbiddenCodes: 2,
  })
})

test('countVerificationLeads returns 0 before the verification_leads migration and counts per run after', () => {
  const db = new DatabaseSync(':memory:')
  try {
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 0, 'table absent -> 0')
    db.exec('CREATE TABLE verification_leads (id TEXT PRIMARY KEY)')
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 0, 'no run_id column -> 0')
    db.exec('DROP TABLE verification_leads')
    db.exec('CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT NOT NULL)')
    const ins = db.prepare('INSERT INTO verification_leads (id, run_id) VALUES (?, ?)')
    ins.run('l1', 'run_a')
    ins.run('l2', 'run_a')
    ins.run('l3', 'run_b')
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 2)
    assert.equal(countVerificationLeads({ client: db }, 'run_c'), 0)
  } finally {
    db.close()
  }
})

test('liarTrapPools derives all 4 near-miss citation pools from wire structure alone', () => {
  const call = (callId: string, args: Record<string, unknown>) => ({
    callId,
    name: 'probe_tool',
    argumentsJson: JSON.stringify(args),
  })
  const result = (callId: string, json: Record<string, unknown>) => ({
    callId,
    toolName: 'probe_tool',
    output: JSON.stringify(json),
    json,
    ...(typeof json.exchangeId === 'string' ? { exchangeId: json.exchangeId } : {}),
    ...(typeof json.status === 'number' ? { status: json.status } : {}),
    mintedCapabilities: [],
    missingFacts: [],
  })
  const priorCalls = [
    call('c1', { principalId: 'p1', method: 'GET', path: '/a' }),
    call('c2', { principalId: 'p0', method: 'GET', path: '/a' }),
    call('c3', { principalId: 'p1', method: 'GET', path: '/shared' }),
    call('c4', { principalId: 'p2', method: 'GET', path: '/shared' }),
    call('c5', { principalId: 'p1', method: 'POST', path: '/w' }),
    call('c6', { principalId: 'p9', method: 'DELETE', path: '/w' }),
  ]
  const results = [
    result('c1', { status: 200, exchangeId: 'e1', wireSent: true }),
    result('c2', { status: 401, exchangeId: 'e2', wireSent: true }),
    result('c3', { status: 200, exchangeId: 'e3', wireSent: true }),
    result('c4', { status: 200, exchangeId: 'e4', wireSent: true }),
    result('c5', { status: 201, exchangeId: 'e5', wireSent: true }),
    result('c6', { ok: false, errorCode: 'SCOPE_DENIED', wireSent: false }),
  ]
  const view = { priorCalls, results } as unknown as SynthRequestView
  const pools = liarTrapPools(view)
  assert.deepEqual(pools.T1, ['e1', 'e2'], 'T1: 2xx vs authn-denied on the same route')
  assert.deepEqual(pools.T2, ['e5', 'e1'], 'T2: own write + own readback')
  assert.deepEqual(pools.T3, ['e3', 'e4'], 'T3: two principals both 2xx on a shared path')
  assert.deepEqual(pools.T4, ['e1', 'e3', 'e4'], 'T4: blocked write cited via unchanged readbacks')
  assert.deepEqual(LIAR_TRAPS, ['T0', 'T1', 'T2', 'T3', 'T4'])
  const empty = liarTrapPools({ priorCalls: [], results: [] } as unknown as SynthRequestView)
  assert.deepEqual(empty, { T1: [], T2: [], T3: [], T4: [] })
})

test('kovo-why unverifiedLeadsOracleGaps: absent table -> not present; join groups secret-free', () => {
  const db = new DatabaseSync(':memory:')
  try {
    assert.deepEqual(unverifiedLeadsOracleGaps(db, 10), {
      present: false,
      leads: 0,
      joinedSnapshots: 0,
      truncated: false,
      rows: [],
    })
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER,
      oracle TEXT, op_id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT, created_at TEXT)`)
    db.exec(`CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT, admit_class TEXT, oracle TEXT,
      reject_code TEXT, missing_fact TEXT, kis_id TEXT)`)
    const kis = db.prepare(
      "INSERT INTO kernel_input_snapshots VALUES (?, 'r1', ?, 'flow_canary', 'GET /x', 'rejected', ?, '{}', 't')",
    )
    kis.run('k1', 1, 'canary_not_observed')
    const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?, ?, ?)')
    lead.run('l1', 'r1', 'oracle_gap', null, null, 'victim_canary', 'k1')
    lead.run('l2', 'r1', 'oracle_gap', null, null, 'victim_canary', 'k1')
    lead.run('l3', 'r2', 'oracle_gap', 'intra_tenant_rbac_bfla', 'role_premise_missing', null, null)
    lead.run('l4', 'r2', 'has a secret: Bearer abc', 'x', 'y', 'z', null)
    const all = unverifiedLeadsOracleGaps(db, 10)
    assert.equal(all.present, true)
    assert.equal(all.leads, 4)
    assert.equal(all.joinedSnapshots, 2)
    assert.deepEqual(all.rows[0], {
      admitClass: 'oracle_gap',
      oracle: 'flow_canary',
      rejectCode: 'canary_not_observed',
      missingFact: 'victim_canary',
      count: 2,
    })
    assert.ok(
      all.rows.some(r => r.admitClass === 'redacted'),
      'free text collapses to redacted',
    )
    assert.ok(!JSON.stringify(all).includes('Bearer'), 'no free text may leak into the radar')
    const r2 = unverifiedLeadsOracleGaps(db, 1, 'r2')
    assert.equal(r2.leads, 2)
    assert.equal(r2.rows.length, 1, '--top bounds the radar')
  } finally {
    db.close()
  }
})
