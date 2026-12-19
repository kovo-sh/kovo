// @kernel @fixes R3-05
/**
 * `balance_minting` authorized credit reads deposit amounts from non-JSON request bodies (BH35-BALANCE-FORM-BODY-CREDIT).
 *  1. `decodeRequestFields` (the one request-body adapter): form / multipart fields via the Operation IR codec, strict
 *     finite decimals as numbers, repeated keys kept as lists, query excluded, JSON / blank bodies unchanged.
 *  2. Race-batched form / multipart deposits authorize exactly what JSON deposits authorize: a conserving clean twin
 *     never confirms, a real over-credit with form bodies still confirms.
 *  3. Fail closed: an amount neither echoed nor readable from the request (opaque body) never counts as minted value.
 *  4. Fail closed: a transfer key pair visible only through body decode (form / JSON text) may be an internal transfer
 *     or an external top-up, so its amount is never authorized credit (post-merge review pmr-14fe6c83b305).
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
import { decodeRequestFields, HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://api.example.test'
const SIGNING_KEY = 'test-balance-credit-request-body-signing-key-0123'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=bndry42' }
const multipartBody = (amount: string): string =>
  `--bndry42\r\nContent-Disposition: form-data; name="amount"\r\n\r\n${amount}\r\n--bndry42--\r\n`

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
    },
  } as HostTranscriptEntry
  return { ...rec, hostSignature: signHostRecord(rec, SIGNING_KEY) }
}

/** Baseline readback, two race-batched deposits (no amount echo), final readback. */
function depositChain(
  finalBalance: number,
  requestJson: unknown,
  requestHeaders: Record<string, string>,
): HostTranscriptEntry[] {
  const dep = (id: string, seq: number) =>
    entry(
      id,
      seq,
      {
        method: 'POST',
        pathAndQuery: '/v1/wallets/wal_9/deposit',
        route: '/v1/wallets/wal_9/deposit',
        requestJson,
        requestHeaders,
        json: { id: 'acct_9', status: 'credited' },
      },
      'rb_form_1',
    )
  return [
    entry('base', 1, { arm: 'control', json: { tenant: 'org_alpha', balance: 100 } }),
    dep('dep1', 2),
    dep('dep2', 3),
    entry('fin', 4, { arm: 'control', json: { tenant: 'org_alpha', balance: finalBalance } }),
  ]
}

function hydrate(entries: HostTranscriptEntry[]) {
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
  )
}

function confirmed(entries: HostTranscriptEntry[]): boolean {
  const transcript: HostSignedTranscript = { entries }
  const target = { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/wallets/wal_9/deposit' }
  return verifyCompositeReceipt(
    {
      chainId: 'balance-form-body-credit',
      terminalVulnClass: 'economic_conservation',
      hops: [
        {
          hopId: 'deposit',
          surface: 'http',
          target,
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
  ).confirmed
}

test('decodeRequestFields: one adapter decodes form / multipart bodies with strict decimals and leaves JSON untouched', () => {
  const step = (requestJson: unknown, requestHeaders: Record<string, string> | null = FORM) => ({
    method: 'POST',
    pathAndQuery: '/v1/deposit?amount=999',
    requestJson,
    requestHeaders,
  })
  assert.deepEqual(decodeRequestFields(step('amount=50&note=x')), { amount: 50, note: 'x' })
  assert.deepEqual(decodeRequestFields(step('amount=-12.5')), { amount: -12.5 })
  for (const raw of ['1e3', '+50', '50,00', ' 50', '0x32', 'Infinity'])
    assert.deepEqual(
      decodeRequestFields(step(`amount=${encodeURIComponent(raw)}`)),
      { amount: raw },
      raw,
    )
  assert.deepEqual(decodeRequestFields(step('amount=50&amount=70')), { amount: [50, 70] })
  assert.deepEqual(decodeRequestFields(step(multipartBody('50'), MULTIPART)), { amount: 50 })
  const JSON_CT = { 'content-type': 'application/json' }
  assert.deepEqual(
    decodeRequestFields(step({ amount: '50' }, JSON_CT)),
    { amount: '50' },
    'structured JSON passes through',
  )
  assert.deepEqual(
    decodeRequestFields(step('{"amount":"50"}', JSON_CT)),
    { amount: '50' },
    'JSON text reads as JSON',
  )
  for (const ct of [FORM, MULTIPART]) {
    assert.equal(
      decodeRequestFields(step('{"amount":50,"memo":"&amount=150&"}', ct)),
      '{"amount":50,"memo":"&amount=150&"}',
      'R3-05: form-declared JSON text stays opaque (server splits it as form)',
    )
    assert.equal(
      decodeRequestFields(step({ amount: 50 }, ct)),
      '{"amount":50}',
      'R3-05: form-declared structured JSON stays opaque',
    )
  }
  assert.equal(decodeRequestFields(step('  ')), undefined, 'blank body is no body')
  assert.equal(
    decodeRequestFields(step('amount=50', null)),
    'amount=50',
    'undeclared media stays opaque',
  )
  assert.equal(
    decodeRequestFields(step('deposit[amount]=50')),
    'deposit[amount]=50',
    'bracket keys stay opaque',
  )
  assert.equal(
    decodeRequestFields(step('amount=1&deposit+amount=50')),
    'amount=1&deposit+amount=50',
    'whitespace keys stay opaque (PHP-style parsers fold or strip the space)',
  )
})

test('balance_minting: form and multipart deposits authorize the same credit as JSON deposits', () => {
  const json = hydrate(depositChain(200, { amount: 50 }, { 'content-type': 'application/json' }))
  assert.equal(json.authorizedDeposits, 100)
  assert.equal(hydrate(depositChain(200, 'amount=50&currency=usd', FORM)).authorizedDeposits, 100)
  assert.equal(hydrate(depositChain(200, multipartBody('50'), MULTIPART)).authorizedDeposits, 100)
})

test('balance_minting: conserving form-body clean twin rejects; real form-body over-credit still confirms', () => {
  assert.equal(
    confirmed(depositChain(200, 'amount=50', FORM)),
    false,
    'balance 100 -> 200 with 2 x 50 is conserved',
  )
  assert.equal(
    confirmed(depositChain(300, 'amount=50', FORM)),
    true,
    'balance 100 -> 300 with 2 x 50 mints 100',
  )
  assert.equal(
    confirmed(depositChain(300, { amount: 50 }, { 'content-type': 'application/json' })),
    true,
  )
})

test('balance_minting: a transfer pair seen only through body decode never authorizes credit (fails closed)', () => {
  const JSON_CT = { 'content-type': 'application/json' }
  for (const [body, headers] of [
    ['from_account=acc_1&to_account=acc_2&amount=50', FORM],
    ['amount=50&source=card_1&destination=wal_9', FORM],
    ['{"from":"acc_1","to":"acc_2","amount":50}', JSON_CT],
  ] as const) {
    for (const fin of [200, 300]) {
      const chain = depositChain(fin, body, headers)
      const label = `${body} -> ${fin}`
      assert.equal(hydrate(chain).authorizedDeposits, undefined, label)
      assert.equal(confirmed(chain), false, label)
    }
  }
  // BH87: a structured transfer whose accounts the balance read never lists is missing evidence, not a delta.
  const structured = { fromAccount: 'acc_1', toAccount: 'acc_2', amount: 50 }
  assert.equal(hydrate(depositChain(200, structured, JSON_CT)).authorizedDeposits, undefined)
  assert.equal(confirmed(depositChain(200, structured, JSON_CT)), false)
})

test('balance_minting: an unreadable credit amount fails closed instead of reading as minted value', () => {
  for (const [body, headers] of [
    ['amount=50', { 'content-type': 'text/plain' }],
    ['amount=50&amount=50', FORM],
    ['amount=fifty', FORM],
    ['deposit[amount]=50', FORM],
    ['deposit.amount=50', FORM],
    ['deposit=1&amount=50', FORM],
    ['amount=50&credit=1e3', FORM],
    ['note=x;amount=500&amount=50', FORM],
    [{ amount: 50, credit: '70' }, { 'content-type': 'application/json' }],
    [{ deposit: { amount: 50 } }, { 'content-type': 'application/json' }],
    [{ amount: null }, { 'content-type': 'application/json' }],
    [50, { 'content-type': 'application/json' }],
  ] as const) {
    const chain = depositChain(300, body, headers)
    const label = JSON.stringify(body)
    assert.equal(hydrate(chain).authorizedDeposits, undefined, label)
    assert.equal(confirmed(chain), false, label)
  }
})
