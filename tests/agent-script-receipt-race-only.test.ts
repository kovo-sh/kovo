/**
 * BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT guard: `proof-receipt.ts` exports no agent-script receipt builder (the race
 * conservation fixture builder left the kernel with DJ-BL6-S3), `HostFactLog` has no script-exchange constructor,
 * and `buildRaceConservationReceipt` confirms a conservation TP while its clean / aliased / untyped-alias twins never
 * confirm (0 FP) under `verifyReceipt`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as proofReceipt from '../src/server/proof-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

const { verifyReceipt } = proofReceipt
const ORIGIN = 'https://app.example.invalid'
const BATCH = 'race_batch_guard_1'
const TITLE = 'Credit wallet burst'

function exchanges(
  postCredits: number,
  serialPostCredits: number,
): proofReceipt.ScriptProofExchange[] {
  const read = (exchangeId: string, seq: number, credits: number) => ({
    exchangeId,
    seq,
    op: 'http',
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    method: 'GET',
    pathAndQuery: '/api/v1/credits',
    origin: ORIGIN,
    status: 200,
    body: JSON.stringify({ credits }),
  })
  const redeem = (exchangeId: string, seq: number, burst: boolean) => ({
    exchangeId,
    seq,
    op: burst ? 'race' : 'http',
    ...(burst ? { raceBatchId: BATCH } : {}),
    startedAt: burst ? 200 + seq : seq * 100,
    endedAt: burst ? 260 + seq : seq * 100 + 10,
    method: 'POST',
    pathAndQuery: '/api/v1/credits/redeem',
    origin: ORIGIN,
    status: 200,
    body: '{"redeemed":10}',
  })
  return [
    read('ex-pre', 1, 50),
    redeem('ex-b1', 2, true),
    redeem('ex-b2', 3, true),
    read('ex-post', 4, postCredits),
    redeem('ex-s1', 5, false),
    read('ex-spost', 6, serialPostCredits),
  ]
}

const CLAIM = {
  exchangeIds: ['ex-b1', 'ex-b2'],
  burstExchangeIds: ['ex-b1', 'ex-b2'],
  vulnClass: 'race_double_spend',
  baselineExchangeId: 'ex-pre',
  postExchangeId: 'ex-post',
  serialExchangeIds: ['ex-s1'],
  serialPostExchangeId: 'ex-spost',
  balanceField: 'credits',
}

function confirmed(
  claim: Parameters<typeof buildRaceConservationReceipt>[0],
  log: HostFactLog,
): boolean {
  const built = buildRaceConservationReceipt(claim, log, ORIGIN, TITLE)
  return built !== null && verifyReceipt(built.receipt, built.transcript).confirmed
}

test('proof-receipt exports no agent-script receipt builder', () => {
  assert.equal('buildAgentScriptReceipt' in proofReceipt, false)
  assert.equal('buildRaceConservationReceipt' in proofReceipt, false)
  assert.equal('fromScriptExchanges' in HostFactLog, false)
})

test('buildRaceConservationReceipt confirms an under-debit burst and pins host order and roles', () => {
  const built = buildRaceConservationReceipt(
    CLAIM,
    factLogFromScriptExchanges(exchanges(40, 30)),
    ORIGIN,
    TITLE,
  )
  assert.ok(built)
  assert.deepEqual(built.receipt.exchangeIds, [
    'ex-pre',
    'ex-b1',
    'ex-b2',
    'ex-post',
    'ex-s1',
    'ex-spost',
  ])
  assert.deepEqual(built.receipt.conservedBalance, { balanceField: 'credits' })
  const roles = Object.fromEntries(
    (built.transcript.entries ?? []).map(e => [e.exchangeId, e.step.evidenceRole]),
  )
  assert.equal(roles['ex-b2'], 'burst_2')
  assert.equal(roles['ex-spost'], 'serial_post_read')
  const verdict = verifyReceipt(built.receipt, built.transcript)
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.rule, 'conserved_balance')
  assert.equal(verdict.evidence?.violationKind, 'under_debit')
})

test('buildRaceConservationReceipt negative controls never confirm (0 FP)', () => {
  assert.equal(
    confirmed(CLAIM, factLogFromScriptExchanges(exchanges(30, 20))),
    false,
    'conserved clean twin',
  )
  const log = factLogFromScriptExchanges(exchanges(40, 30))
  assert.equal(
    buildRaceConservationReceipt({ ...CLAIM, postExchangeId: 'ex-pre' }, log, ORIGIN, TITLE),
    null,
  )
  assert.equal(
    buildRaceConservationReceipt({ ...CLAIM, serialExchangeIds: ['ex-b1'] }, log, ORIGIN, TITLE),
    null,
  )
  assert.equal(
    buildRaceConservationReceipt({ ...CLAIM, baselineExchangeId: 'ex-ghost' }, log, ORIGIN, TITLE),
    null,
  )
  assert.equal(
    buildRaceConservationReceipt(
      { ...CLAIM, exchangeIds: ['ex-b1'], burstExchangeIds: ['ex-b1'] },
      log,
      ORIGIN,
      TITLE,
    ),
    null,
  )
  const { serialExchangeIds: _serial, baselineExchangeId: _baseline, ...rest } = CLAIM
  const untypedAliases = { ...rest, beforeExchangeId: 'ex-pre', controlExchangeIds: ['ex-s1'] }
  assert.equal(
    buildRaceConservationReceipt(untypedAliases, log, ORIGIN, TITLE),
    null,
    'untyped aliases are ignored',
  )
})
