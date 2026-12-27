// @kernel
/**
 * QA lossy-identity-keys third cycle (`c60-99b838a66c`, `c60-5c7226d52f`, `systemic-504f2badc2`): four kernel sites
 * folded two wire-distinct values into one identity, each admitting a clean twin. Each rejecting FP pin admitted (or
 * bound) on the pre-fix kernel; each clean twin still confirms.
 *   (a) `grant-window-hops.ts`: an unquoted 20-digit share code is issued as its wire numeral, so its in-window
 *       redemption vetoes `grant_window_token_relay` (the double's `String` spelling never matched the redeemed digits);
 *   (b) `object-binding-audience.ts` `coLocatesInOneObject`: a mint whose id numeral the double rounds onto the probed
 *       key never anchors the canary (`exactNumerals` veto);
 *   (c) `credential-provenance.ts` `canonicalFullQuery`: a denied control on `?id=7%26scope%3Dorg` (one pair) never
 *       binds a probe on `?id=7&scope=org` (two pairs), nor a malformed escape;
 *   (d) `family-3.ts` `evaluateStateDeltaAndConservation`: a readback repeating the quantity key is ambiguous.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  canAllowCredentiallessRootWithoutAuthHop,
  KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL,
} from '../src/server/kernel/invariants/credential-provenance.ts'
import { evaluateStateDeltaAndConservation } from '../src/server/kernel/oracles/family-3.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { HostSignedRecord } from '../src/server/kernel/oracles/family-1.ts'

/** A 20-digit numeral and the distinct numeral its IEEE-754 double prints as. */
const WIRE_CODE = '12345678901234567891'
const DOUBLE_SPELLING = String(Number(WIRE_CODE))
assert.notEqual(DOUBLE_SPELLING, WIRE_CODE)

describe('(a) grant-window-hops: an unquoted 20-digit share code is issued as its wire numeral', () => {
  const ORIGIN = 'https://app.example.test'
  const ex = (
    id: string,
    seq: number,
    persona: 'owner' | 'attacker',
    method: string,
    path: string,
    over: Partial<RawFactExchangeInput> = {},
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { accept: 'application/json', cookie: `sid=lik-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  })
  const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      cookie: 'sid=lik-owner',
    },
    requestBody: '{"title":"q3 plan"}',
    responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
  })
  const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', {
    responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
  })
  const verdict = (hops: readonly RawFactExchangeInput[]): 'admitted' | GrantWindowRejectCode => {
    const s = sealLedger([
      ...hops.filter(h => h.seq === 0),
      ANCHOR,
      ...hops.filter(h => h.seq !== 0),
      PROBE,
    ])
    assert.ok(s !== null)
    const at = (id: string) => s.arms.get(id)!
    const v = crossTenantGrantWindow(
      {
        probe: at('probe'),
        anchor: at('anchor'),
        ledger: [...s.arms.values()],
        entityPath: null,
        hostMints: [],
        issuedExemptions: NO_ISSUED_EXEMPTIONS,
      },
      s.p,
    )
    return v.kind === 'admitted' ? 'admitted' : v.code
  }
  const issue = (code: string) =>
    ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/share', {
      responseBody: `{"code":${code}}`,
    })
  const redeem = ex('redeem', 6, 'attacker', 'GET', `/api/redeem?code=${WIRE_CODE}`)

  test('FP pin: the redemption of an unquoted 20-digit owner-issued code vetoes token_relay', () => {
    assert.equal(verdict([issue(WIRE_CODE), redeem]), 'grant_window_token_relay')
  })

  test('the quoted spelling of the same code vetoes as before', () => {
    assert.equal(verdict([issue(`"${WIRE_CODE}"`), redeem]), 'grant_window_token_relay')
  })

  test('a non-canonical numeral still relays its decoded reading (`1.0e3` sent back as 1000)', () => {
    const back = ex('redeem', 6, 'attacker', 'GET', '/api/redeem?code=1000')
    assert.equal(verdict([issue('1.0e3'), back]), 'grant_window_token_relay')
  })

  test('clean twin: a pre-anchor prober hop that sent the code whole in a JSON body stays persona-static', () => {
    const pre = {
      ...ex('pre', 0, 'attacker', 'POST', '/api/redeem', {
        requestHeaders: {
          accept: 'application/json',
          'content-type': 'application/json',
          cookie: 'sid=lik-attacker',
        },
        requestBody: `{"code":${WIRE_CODE}}`,
      }),
      sentOrder: 1,
      doneOrder: 2,
    }
    assert.equal(verdict([pre, issue(WIRE_CODE), redeem]), 'admitted')
  })

  test('clean twin: an issued code the redeemer never sends admits', () => {
    assert.equal(verdict([issue('98765432109876543210')]), 'admitted')
  })

  test('a pre-anchor hop whose request body repeats a key is blind and exempts nothing (fail closed)', () => {
    const pre = {
      ...ex('pre', 0, 'attacker', 'POST', '/api/redeem', {
        requestHeaders: {
          accept: 'application/json',
          'content-type': 'application/json',
          cookie: 'sid=lik-attacker',
        },
        requestBody: `{"code":"other","code":${WIRE_CODE}}`,
      }),
      sentOrder: 1,
      doneOrder: 2,
    }
    assert.equal(verdict([pre, issue(WIRE_CODE), redeem]), 'grant_window_token_relay')
  })
})

describe('(c) credential-provenance: an encoded query never collides with its decoded split', () => {
  const ORIGIN = 'https://portal.example.test'
  const T0 = 1_700_000_000_000
  const anonEntry = (id: 'ctl' | 'prb', path: string, span: readonly [number, number]) => {
    const probe = id === 'prb'
    const json = probe
      ? { records: [{ id: 'rec-1', email: 'ops@portal.example.test' }] }
      : { error: 'denied' }
    return {
      exchangeId: id,
      origin: ORIGIN,
      timestampMs: T0 + span[1],
      startedAt: T0 + span[0],
      endedAt: T0 + span[1],
      actorPersona: null,
      cleanSession: true,
      step: {
        id,
        arm: probe ? 'probe' : 'control',
        method: 'GET',
        route: '/api/admin/records',
        pathAndQuery: path,
        status: probe ? 200 : 401,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json,
        body: JSON.stringify(json),
        responseHeaders: { 'content-type': 'application/json' },
        requestHeaders: probe
          ? { authorization: `Bearer ${KERNEL_SYNTHETIC_INVALID_BEARER_SENTINEL}` }
          : {},
      },
    } as unknown as HostTranscriptEntry
  }
  const binds = (controlPath: string, probePath: string): boolean => {
    const [c, p] = [anonEntry('ctl', controlPath, [0, 10]), anonEntry('prb', probePath, [400, 500])]
    return canAllowCredentiallessRootWithoutAuthHop({
      receipt: {
        hops: [{ hopId: 'hop_1' }],
        terminalImpact: { preChainControlExchangeIds: ['ctl'] },
      } as unknown as CompositeProofReceipt,
      execEntries: [p],
      termHopExchangeIds: ['prb'],
      termEx: p,
      termContract: 'access_control',
      isCrossTenantCls: false,
      entriesById: new Map([c, p].map(e => [e.exchangeId, e] as const)),
      options: {},
    })
  }

  test('FP pin: a control denied on one encoded pair never binds a probe on two decoded pairs', () => {
    assert.equal(
      binds('/api/admin/records?id=7%26scope%3Dorg', '/api/admin/records?id=7&scope=org'),
      false,
    )
  })

  test('FP pin: a malformed escape names no single value (fail closed)', () => {
    assert.equal(binds('/api/admin/records?id=%zz', '/api/admin/records?id=%25zz'), false)
  })

  test('clean twins: the same query (and the same pairs reordered) still binds', () => {
    assert.equal(
      binds('/api/admin/records?id=7&scope=org', '/api/admin/records?id=7&scope=org'),
      true,
    )
    assert.equal(
      binds('/api/admin/records?scope=org&id=7', '/api/admin/records?id=7&scope=org'),
      true,
    )
    assert.equal(
      binds('/api/admin/records?id=7%26scope%3Dorg', '/api/admin/records?id=7%26scope%3Dorg'),
      true,
    )
  })
})

describe('(d) family-3: a repeated quantity key is an ambiguous conservation operand', () => {
  const SIG = 'host-sig-lossy-identity'
  const rec = (id: string, ts: number, o: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
    id,
    hostSignature: SIG,
    timestampMs: ts,
    status: 200,
    method: 'GET',
    route: '/v1/workspace',
    actorId: 'member_a',
    ...o,
  })
  const actions = [1, 2, 3].map(i =>
    rec(`inv-${i}`, 200 + i, {
      method: 'POST',
      route: '/v1/workspace/invites',
      json: { invited: true },
    }),
  )
  const evaluate = (baselineBody: string) =>
    evaluateStateDeltaAndConservation({
      baselineReadback: rec('base', 100, { body: baselineBody }),
      actions,
      finalReadback: rec('fin', 300, { body: '{"seatsUsed":8}' }),
      quantitySelector: '$.seatsUsed',
      controlDelta: 0,
    })

  test('FP pin: a baseline repeating the quantity key never proves a violation', () => {
    const d = evaluate('{"seatsUsed":9,"seatsUsed":5}')
    assert.equal(d.satisfied, false)
    assert.equal(d.reason, 'ambiguous_conservation_quantity')
  })

  test('clean twin: the single-key baseline still proves the violation', () => {
    const d = evaluate('{"seatsUsed":5}')
    assert.equal(d.satisfied, true, d.reason)
    assert.equal(d.evidence?.observedDelta, 3)
  })
})

const CASE_ID = 'r305-lossy-identity-keys-dataflow-c60-99b838a66c-fp'

test(`R3-05 corpus ${CASE_ID}: a rejecting FP case covering the four migrated identities`, () => {
  const corpus = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
  ) as { id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of [
    'src/server/kernel/causal/adapters/grant-window-hops.ts',
    'src/server/kernel/support/object-binding-audience.ts',
    'src/server/kernel/invariants/credential-provenance.ts',
    'src/server/kernel/oracles/family-3.ts',
  ])
    assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
})
