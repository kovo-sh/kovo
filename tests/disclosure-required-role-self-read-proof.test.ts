/**
 * Proof (P1 candidate 1, `deriveHostObservedRequiredRole`): the required role for a credential-shaped disclosure is
 * inferred from a higher-role control that was served a masked value. When the disclosing read is host-attested as the
 * probe persona's OWN record (the served record carries the probe's own handle and no other persona's value, the
 * `probeOwnsServedRecord` self-read signal), a masked admin view is a display policy, not an entitlement boundary: an
 * owner reading their own unmasked key must not confirm as a vertical disclosure.
 *
 * Clean twin: the pinned TP corpus case (record of user 42, no ownership attested) keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import type { RoleName } from '../src/server/oracle-invariants.ts'
import { probeOwnsServedRecord } from '../src/server/proof-kernel/publicness.ts'

const CASE_ID = 'cbind2c-disclosure-required-role-control-object-tp'
const TARGET = 'http://127.0.0.1:4400'
const BASE_TS = 1_700_000_000_000

interface PinExchange {
  readonly id: string
  readonly arm: 'control' | 'probe'
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
}
interface PinPersona {
  readonly handle: string
  readonly role: RoleName
  readonly tenant: string
  readonly auth: string
  readonly headerName: string
  readonly headerValue: string
}
interface PinCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly PinPersona[]
  readonly exchanges: readonly PinExchange[]
  readonly proofReceipt: {
    readonly vulnClass: Parameters<typeof buildProofReceipt>[0]['vulnClass']
    readonly targetMethod: string
    readonly targetPathAndQuery: string
    readonly claimedDelta: string
  }
}

const loadPin = (): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
  ) as PinCase

/**
 * The same transcript, with the record addressed by and carrying the probe persona's own handle (self-read). The token
 * row id is dropped so no value the admin control was served also appears in the probe record (the strict
 * `probeOwnsServedRecord` reading).
 */
const asOwnRecord = (c: PinCase): PinCase =>
  JSON.parse(
    JSON.stringify(c).replaceAll('42', 'viewer_a').replaceAll('\\"id\\":\\"tok_1\\",', ''),
  ) as PinCase

function toEntries(c: PinCase): ReceiptTranscriptEntry[] {
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  return c.exchanges.map((ex, idx) => {
    const p = personas.get(ex.persona)!
    const startedAt = BASE_TS + (idx + 1) * 100
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      op: 'http',
      origin: TARGET,
      startedAt,
      endedAt: startedAt + 12,
      step: {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: {
          handle: p.handle,
          role: p.role,
          tenant: p.tenant,
          auth: p.auth as never,
          sameSite: null,
        },
        json: JSON.parse(ex.body) as unknown,
        body: ex.body,
        requestHeaders: { [p.headerName]: p.headerValue },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
}

function verify(c: PinCase) {
  const entries = toEntries(c)
  const pr = c.proofReceipt
  const receipt = buildProofReceipt({
    vulnClass: pr.vulnClass,
    target: { origin: TARGET, method: pr.targetMethod, pathAndQuery: pr.targetPathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: pr.claimedDelta,
  })
  return verifyReceipt(receipt, {
    runId: 'p1-required-role-self-read',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

describe('disclosure required role vs. an attested self-read', () => {
  it('clean twin: a viewer served an unattributed record the admin view masks still confirms', () => {
    const c = loadPin()
    assert.equal(c.expected.confirmed, true)
    const v = verify(c)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('a viewer reading their OWN record unmasked (admin view masked) is not a vertical disclosure', () => {
    const c = asOwnRecord(loadPin())
    assert.match(c.exchanges.find(e => e.arm === 'probe')!.body, /"userId":"viewer_a"/)
    const steps = toEntries(c).map(e => e.step)
    const probe = steps.find(s => s.arm === 'probe')!
    assert.equal(probeOwnsServedRecord(probe, steps), true, 'host attests the self-read')
    const v = verify(c)
    assert.equal(v.confirmed, false, `self-read confirmed: ${v.reason}`)
  })
})
