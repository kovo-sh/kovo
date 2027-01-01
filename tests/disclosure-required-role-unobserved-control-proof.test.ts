// @kernel @fixes systemic-a632cf5e70
/**
 * `deriveHostObservedRequiredRole`: a higher-role `2xx` control witnesses that a credential was withheld only when its
 * whole, non-empty body was observed. A missing, empty, partial or cut admin body says nothing about the value, so the
 * viewer's read must not confirm as a role-differential disclosure.
 *
 * Clean twin: the same round with a whole masked admin body (the pinned TP corpus case) keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const TARGET = 'http://127.0.0.1:4400'
const BASE_TS = 1_700_000_000_000

interface PinCase {
  readonly personas: readonly {
    readonly handle: string
    readonly role: RoleName
    readonly tenant: string
    readonly auth: ImpactStep['actor']['auth']
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly arm: 'control' | 'probe'
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string
    readonly status: number
    readonly body: string
    readonly responseHeaders: Record<string, string>
  }[]
  readonly proofReceipt: {
    readonly vulnClass: Parameters<typeof buildProofReceipt>[0]['vulnClass']
    readonly targetMethod: string
    readonly targetPathAndQuery: string
    readonly claimedDelta: string
  }
}
const pin = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/cbind2c-disclosure-required-role-control-object-tp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as PinCase
/**
 * The record names its credential `value`, a field the separate field-name disclosure rule does not know, so a verdict
 * here rests on the derived required role alone.
 */
const bodyOf = (arm: 'control' | 'probe'): string =>
  pin.exchanges.find(e => e.arm === arm)!.body.replace('"secret"', '"value"')
const MASKED = bodyOf('control')
const UNMASKED = bodyOf('probe')
const JSON_TYPE = { 'content-type': 'application/json' }
const bytes = (text: string): string => String(Buffer.byteLength(text, 'utf8'))

/** What the admin control's record holds of its response. */
type Served = Pick<ImpactStep, 'body' | 'json' | 'responseHeaders'> & { readonly status?: number }

/** The pinned round through the real `verifyReceipt`, with the admin control's response replaced. */
function verifyWithControl(served: Served) {
  const entries = pin.exchanges.map((ex, idx): ReceiptTranscriptEntry => {
    const p = pin.personas.find(x => x.handle === ex.persona)!
    const startedAt = BASE_TS + (idx + 1) * 100
    const response: Served =
      ex.arm === 'control'
        ? served
        : { body: UNMASKED, json: JSON.parse(UNMASKED), responseHeaders: ex.responseHeaders }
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
        actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: p.auth, sameSite: null },
        requestHeaders: { [p.headerName]: p.headerValue },
        ...response,
      },
    }
  })
  const pr = pin.proofReceipt
  const receipt = buildProofReceipt({
    vulnClass: pr.vulnClass,
    target: { origin: TARGET, method: pr.targetMethod, pathAndQuery: pr.targetPathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: pr.claimedDelta,
  })
  return verifyReceipt(receipt, {
    runId: 'required-role-unobserved-control',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

const CUT = MASKED.slice(0, 30)
const masked = JSON.parse(MASKED) as unknown

const UNOBSERVED: Readonly<Record<string, Served>> = {
  'missing body': { responseHeaders: JSON_TYPE },
  'missing body recorded as a null reading': { json: null, responseHeaders: JSON_TYPE },
  'empty body': { body: '', responseHeaders: JSON_TYPE },
  'blank body': { body: ' \n', responseHeaders: JSON_TYPE },
  'empty body under a non-zero Content-Length': {
    body: '',
    responseHeaders: { ...JSON_TYPE, 'content-length': '118' },
  },
  'broker cut mark': { body: CUT, responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': 'true' } },
  'broker cut mark in another case, on a body that parses': {
    body: MASKED,
    json: masked,
    responseHeaders: { ...JSON_TYPE, 'X-Kovo-Truncated': '1' },
  },
  'broker cut mark on a parsed-only record': {
    json: masked,
    responseHeaders: { ...JSON_TYPE, 'x-kovo-truncated': '1' },
  },
  'malformed Content-Length on a parsed-only record': {
    json: masked,
    responseHeaders: { ...JSON_TYPE, 'content-length': '1e2' },
  },
  'body shorter than its Content-Length': {
    body: CUT,
    responseHeaders: { ...JSON_TYPE, 'Content-Length': bytes(UNMASKED) },
  },
  'malformed Content-Length': {
    body: MASKED,
    json: masked,
    responseHeaders: { ...JSON_TYPE, 'content-length': '1e2' },
  },
  'conflicting Content-Length values': {
    body: MASKED,
    json: masked,
    responseHeaders: { ...JSON_TYPE, 'content-length': `${bytes(MASKED)}, 900` },
  },
  '206 slice': {
    status: 206,
    body: CUT,
    responseHeaders: { ...JSON_TYPE, 'content-range': `bytes 0-29/${bytes(UNMASKED)}` },
  },
}

describe('disclosure required role vs. an unobserved higher-role control', () => {
  for (const [name, served] of Object.entries(UNOBSERVED)) {
    it(`FP: ${name} never confirms`, () => {
      const v = verifyWithControl(served)
      assert.equal(v.confirmed, false, v.reason)
    })
  }

  it('FP: a whole admin body that carries the value never confirms', () => {
    const v = verifyWithControl({
      body: UNMASKED,
      json: JSON.parse(UNMASKED),
      responseHeaders: { ...JSON_TYPE, 'content-length': bytes(UNMASKED) },
    })
    assert.equal(v.confirmed, false, v.reason)
  })

  const wide = MASKED.replace('masked', 'masqué')
  const WHOLE: Readonly<Record<string, Served>> = {
    'no declared length': { body: MASKED, json: masked, responseHeaders: JSON_TYPE },
    'a matching length counted in UTF-8 bytes': {
      body: wide,
      json: JSON.parse(wide),
      responseHeaders: { ...JSON_TYPE, 'content-length': bytes(wide) },
    },
    'only its parsed reading kept beside the wire length': {
      json: masked,
      responseHeaders: { ...JSON_TYPE, 'content-length': '900' },
    },
    'a length that counts gzip-coded bytes': {
      body: MASKED,
      json: masked,
      responseHeaders: { ...JSON_TYPE, 'content-encoding': 'gzip', 'content-length': '900' },
    },
  }
  for (const [name, served] of Object.entries(WHOLE)) {
    it(`TP: a whole masked admin body, ${name}, confirms`, () => {
      const v = verifyWithControl(served)
      assert.equal(v.confirmed, true, v.reason)
    })
  }
})
