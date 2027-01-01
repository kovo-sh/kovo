// @kernel
/**
 * `balance_minting` authorized credit of a batch deposit whose rows carry EQUAL amounts. A request
 * `{deposits:[{amount:50},{amount:50}]}` authorizes 100, never 50: two such accepted requests in one race batch that move
 * the balance 0 -> 200 conserve value, so the signed composite receipt must not confirm. The unequal batch, the equal
 * batch echoed by the response, and the scalar over-credit positive pin the neighbouring states.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://api.example.test'
const SIGNING_KEY = 'test-balance-equal-batched-deposits-signing-key-0123'
const OK = { status: 'ok' }
const batch = (...amounts: number[]) => ({ deposits: amounts.map(amount => ({ amount })) })

function entry(
  id: string,
  seq: number,
  step: Partial<ImpactStep>,
  raceBatchId?: string,
): HostTranscriptEntry {
  const rec = {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: 1000 + seq * 100,
    seq,
    actorPersona: 'member_a',
    actorRoleLabel: 'member (org_alpha)',
    actorTenant: 'org_alpha',
    cleanSession: true,
    ...(raceBatchId ? { op: 'race', raceBatchId } : {}),
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      pathAndQuery: '/v1/balance',
      route: '/v1/balance',
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_alpha',
        auth: 'bearer',
        sameSite: null,
      },
      ...step,
      body: JSON.stringify(step.json),
    },
  } as HostTranscriptEntry
  return { ...rec, hostSignature: signHostRecord(rec, SIGNING_KEY) }
}

/** Balance 0, two accepted deposits of one race batch, then the final balance. */
function depositChain(finalBalance: number, requestJson: unknown, response: unknown = OK) {
  const deposit = (id: string, seq: number) =>
    entry(
      id,
      seq,
      {
        method: 'POST',
        pathAndQuery: '/v1/deposits',
        route: '/v1/deposits',
        requestJson,
        requestHeaders: { 'content-type': 'application/json' },
        json: response,
      },
      'rb_deposits_1',
    )
  return [
    entry('base', 1, { arm: 'control', json: { tenant: 'org_alpha', balance: 0 } }),
    deposit('dep1', 2),
    deposit('dep2', 3),
    entry('fin', 4, { arm: 'control', json: { tenant: 'org_alpha', balance: finalBalance } }),
  ]
}

function authorizedDeposits(entries: HostTranscriptEntry[]): unknown {
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'balance_minting',
      baselineReadback: 'base',
      actions: ['dep1', 'dep2'],
      finalReadback: 'fin',
    },
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
    'sig',
  ).authorizedDeposits
}

function verdict(entries: HostTranscriptEntry[]) {
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(
    {
      chainId: 'balance-equal-batched-deposits',
      terminalVulnClass: 'economic_conservation',
      hops: [
        {
          hopId: 'deposit',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/deposits' },
          exchangeIds: ['dep1', 'dep2'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Concurrent deposits',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'deposit',
        terminalExchangeId: 'dep2',
        summary: 'Concurrent deposits minted balance.',
        claimedImpact: 'Concurrent deposits minted balance.',
        oracleFamily: 'economic_conservation',
        oracleInput: {
          equation: 'balance_minting',
          baselineReadbackExchangeId: 'base',
          finalReadbackExchangeId: 'fin',
          actionExchangeIds: ['dep1', 'dep2'],
        },
        preChainControlExchangeIds: ['base'],
        postChainReadbackExchangeIds: ['fin'],
      },
      replayMode: 'fresh_clean_replay',
    },
    transcript,
    {
      signingKey: SIGNING_KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['member_a'],
      personaRoleLabels: { member_a: 'member (org_alpha)' },
    },
  )
}

/** Either the exact credit (2 x 100) or a fail-closed refusal is correct; an under-count is not. */
function assertConserved(entries: HostTranscriptEntry[]): void {
  const credit = authorizedDeposits(entries)
  const v = verdict(entries)
  assert.equal(v.confirmed, false, `conserved 0 -> 200 confirmed: ${JSON.stringify(v)}`)
  assert.ok(credit === undefined || credit === 200, `authorized credit read as ${String(credit)}`)
}

test('balance_minting: a conserving race of equal-amount batch deposits never confirms', () => {
  assertConserved(depositChain(200, batch(50, 50)))
})

test('balance_minting: a conserving race whose responses echo the equal batch rows never confirms', () => {
  assertConserved(depositChain(200, batch(50, 50), { status: 'ok', ...batch(50, 50) }))
})

test('balance_minting: a conserving race of unequal-amount batch deposits never confirms', () => {
  const chain = depositChain(220, batch(50, 60))
  assert.equal(verdict(chain).confirmed, false)
})

test('balance_minting positive twin: a scalar deposit race credited twice over still confirms', () => {
  const chain = depositChain(200, { amount: 50 })
  assert.equal(authorizedDeposits(chain), 100)
  assert.equal(verdict(chain).confirmed, true)
  assert.equal(
    verdict(depositChain(100, { amount: 50 })).confirmed,
    false,
    'conserving scalar race',
  )
})

test('balance_minting positive twin: an equal batch race that rises past every row still confirms', () => {
  for (const response of [OK, { status: 'ok', ...batch(50, 50) }]) {
    const chain = depositChain(300, batch(50, 50), response)
    assert.equal(authorizedDeposits(chain), 200)
    assert.equal(verdict(chain).confirmed, true)
  }
})

test('balance_minting: a batch keyed by id, or answered with one row, counts every equal row', () => {
  const keyed = { deposits: { d1: { amount: 50 }, d2: { amount: 50 } } }
  assertConserved(depositChain(200, keyed))
  assertConserved(depositChain(200, batch(50, 50), { status: 'ok', amount: 50 }))
  assertConserved(
    depositChain(200, { code: 'pair' }, { edges: batch(50, 50).deposits.map(node => ({ node })) }),
  )
})

test('balance_minting positive twin: one credit named twice is no batch and still confirms', () => {
  const views: readonly (readonly [unknown, unknown])[] = [
    [{ amount: 50, deposit_amount: 50 }, OK],
    [{ amount: 50, items: [{ amount: 50 }] }, OK],
    [{ amount: 50 }, { payment: { amount: 50 }, transaction: { amount: 50 } }],
  ]
  for (const [request, response] of views) {
    const chain = depositChain(200, request, response)
    assert.equal(authorizedDeposits(chain), 100)
    assert.equal(verdict(chain).confirmed, true)
  }
})
