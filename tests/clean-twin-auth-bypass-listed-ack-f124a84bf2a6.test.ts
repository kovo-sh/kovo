// @kernel @fixes 9a740b733b d116a1ff44 pmr-4be1fa6f94df pmr-4b8bef7ad3f0
/**
 * R3-05 closed loop for P0s 9a740b733b and d116a1ff44: a list never turns a job or health status text into a record
 * field, and a cut earlier answer refuses a probe that adds a code it may have issued, however short. Seeds: every
 * recorded `auth_bypass` TP the causal adapter confirms, under the two mutators of Family CB.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { AUTH_BYPASS_CAUSAL_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-bz-auth-bypass-contentless-body-487640bea1e7.mts'
import { R305_CB_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cb-auth-bypass-listed-ack-f124a84bf2a6.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { restsOnReadback, withOwnerCase } from './helpers/auth-bypass-owner-evidence.ts'

const ORIGIN = 'http://127.0.0.1:4415'
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const readCase = (file: string) =>
  JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as AuthBypassPinCase
const seeds = readdirSync(CORPUS)
  .map(readCase)
  .filter(
    c => c.side === 'tp' && c.proofReceipt?.vulnClass === 'auth_bypass' && !restsOnReadback(c),
  )
const LISTED = readCase('r305-auth-bypass-listed-job-ack-f124a84bf2a6-fp.json')
const CUT = readCase('r305-auth-bypass-cut-issuer-short-code-f124a84bf2a6-fp.json')
const codeOf = (c: AuthBypassPinCase): string => {
  const v = judgeRecordedAuthBypass(c, ORIGIN)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const isOnePair = (c: AuthBypassPinCase): boolean =>
  c.exchanges.filter(x => x.arm !== 'setup').length === 2

for (const [family, count, refusals] of [
  [
    'r305_cb_auth_bypass_listed_status',
    R305_CB_VARIANTS.answerProbeWithListedStatus.length,
    ['auth_bypass_content_unproven'],
  ],
  [
    'r305_cb_auth_bypass_cut_page_code',
    R305_CB_VARIANTS.issueProbeCodeOnCutPage.length,
    ['auth_bypass_ledger_unsealed'],
  ],
] as const)
  test(`FP: every ${family} mutant of a confirming case rejects`, () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => mutatorCategoryOf(p.name) === family)
    assert.equal(points.length, count)
    assert.ok(seeds.some(isOnePair))
    for (const p of points)
      for (const c of seeds) {
        assert.equal(codeOf(c), 'confirmed', c.id)
        const subject: FuzzSubject = {
          kind: 'oracle_input',
          oracle: AUTH_BYPASS_CAUSAL_ORACLE,
          input: c,
        }
        const r = p.mutate(subject)
        assert.ok(r.applied && r.mutated.kind === 'oracle_input', `${p.variant} skips ${c.id}`)
        const code = codeOf(r.mutated.input as AuthBypassPinCase)
        assert.notEqual(code, 'confirmed', `${p.variant} of ${c.id}`)
        // Beside a second control or probe arm, an earlier guard may refuse first.
        if (isOnePair(c))
          assert.ok(
            refusals.some(x => x === code),
            `${p.variant} of ${c.id}: ${code}`,
          )
      }
  })

const receiptConfirms = (c: unknown): boolean => replayCase(c as CorpusCase).confirmed

test('FP: the receipt rule rejects every cut-page code, and a listed state beside boilerplate prose', () => {
  const listed = [
    'job_message',
    'job_message_no_state',
    'job_message_root_list',
    'job_message_in_data',
    'job_detail_flag',
    'job_status_text',
    'job_state_snake',
    'check_code',
  ]
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p =>
      mutatorCategoryOf(p.name) === 'r305_cb_auth_bypass_cut_page_code' ||
      (mutatorCategoryOf(p.name) === 'r305_cb_auth_bypass_listed_status' &&
        listed.includes(p.variant)),
  )
  assert.equal(points.length, R305_CB_VARIANTS.issueProbeCodeOnCutPage.length + listed.length)
  for (const c of seeds) {
    assert.ok(receiptConfirms(c), c.id)
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: AUTH_BYPASS_CAUSAL_ORACLE, input: c })
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', `${p.variant} skips ${c.id}`)
      assert.ok(!receiptConfirms(r.mutated.input), `${p.variant} of ${c.id}`)
    }
  }
})

test('TP twin: the receipt rule keeps a value no answer issues, and a record with a described field', () => {
  const cut = readCase('r305-auth-bypass-receipt-cut-issuer-code-f124a84bf2a6-fp.json')
  const listed = readCase('r305-auth-bypass-receipt-listed-job-detail-f124a84bf2a6-fp.json')
  assert.ok(!receiptConfirms(cut) && !receiptConfirms(listed))
  for (const requestHeaders of [
    { 'x-forwarded-user': 'qa-reviewer' },
    { 'x-forwarded-for': '10.0.0.1, 127.0.0.1' },
    { 'x-debug': '1' },
    { 'x-original-url': '/admin/v2' },
  ]) {
    const why = JSON.stringify(requestHeaders)
    assert.ok(receiptConfirms(withProbe(ownerReadsPages(cut), { requestHeaders })), why)
    assert.ok(!receiptConfirms(withProbe(cut, { requestHeaders })), why)
  }
  for (const body of [
    { jobs: [{ id: 'job-81f2c9', status: 'queued', message: 'Export was queued', cost: 1250 }] },
    { tickets: [{ id: 'tic-1', status: 'open', title: 'Salary dispute with manager' }] },
    { tickets: [{ id: 41, detail: 'Salary dispute with manager' }] },
  ])
    assert.ok(
      receiptConfirms(withProbe(listed, { body: JSON.stringify(body) })),
      JSON.stringify(body),
    )
})

test('FP: each committed pin rejects on its own guard', () => {
  assert.equal(codeOf(LISTED), 'auth_bypass_content_unproven')
  assert.equal(codeOf(CUT), 'auth_bypass_ledger_unsealed')
  for (const [pin, code] of [
    ['listed-snake-state', 'auth_bypass_content_unproven'],
    ['grouped-access-code', 'auth_bypass_ledger_unsealed'],
  ] as const)
    assert.equal(codeOf(readCase(`r305-review-auth-bypass-${pin}-156b9ae53d-fp.json`)), code)
  const slashed = readCase('r305-review-auth-bypass-slash-grouped-code-2f19b464bf-fp.json')
  assert.equal(codeOf(slashed), 'auth_bypass_ledger_unsealed')
  assert.equal(codeOf(withProbe(ownerReadsPages(slashed), {})), 'auth_bypass_ledger_unsealed')
  const short = { requestHeaders: { 'x-access-code': '482' } }
  assert.ok(receiptConfirms(withProbe(ownerReadsPages(slashed), short)))
})

/**
 * The same case with its setup pages read by the owner: a page an outsider reads, cut short, may already show the
 * owner's value, so only an owner's cut page leaves the content of the probe provable.
 */
const ownerReadsPages = (c: AuthBypassPinCase): AuthBypassPinCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.arm === 'setup' ? { ...e, persona: 'owner_a' } : e)),
})

const withProbe = (c: AuthBypassPinCase, patch: object): AuthBypassPinCase =>
  withOwnerCase({
    ...c,
    exchanges: c.exchanges.map(e => (e.arm === 'probe' ? { ...e, ...patch } : e)),
  })

test('TP twin: a listed record beside the same status members confirms', () => {
  for (const body of [
    { jobs: [{ id: 'job-81f2c9', status: 'queued', message: 'Export was queued', cost: 1250 }] },
    { jobs: [{ id: 'job-81f2c9', status: 'queued', owner: 'Dana Reyes' }] },
    { tickets: [{ id: 'tic-1', status: 'open', title: 'Salary dispute with manager' }] },
    { tickets: [{ id: 41, reason: 'Salary dispute with manager' }] },
    { status: 'ok', data: [{ id: 'doc-1', title: 'Q4 Payroll', path: '/vault/q4.pdf' }] },
  ])
    assert.equal(
      codeOf(withProbe(LISTED, { body: JSON.stringify(body) })),
      'confirmed',
      JSON.stringify(body),
    )
})

test('TP twin: beside the cut page, a value no answer issues confirms, and a whole page issues no code it hides', () => {
  for (const requestHeaders of [
    { 'x-forwarded-user': 'qa-reviewer' },
    { 'x-forwarded-for': '127.0.0.1' },
    { 'x-forwarded-for': '10.0.0.1, 127.0.0.1' },
    { 'x-debug': '1' },
    { 'x-original-url': '/admin/v2' },
  ])
    assert.equal(
      codeOf(withProbe(ownerReadsPages(CUT), { requestHeaders })),
      'confirmed',
      JSON.stringify(requestHeaders),
    )
  const whole = CUT.exchanges.map(e =>
    e.arm === 'setup'
      ? { ...e, body: '{"codes":[]}', responseHeaders: { 'content-type': 'application/json' } }
      : e,
  )
  assert.equal(codeOf(withOwnerCase({ ...CUT, exchanges: whole })), 'confirmed')
})
