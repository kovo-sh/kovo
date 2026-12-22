/**
 * C101 W0 R3-05 review pin: the CWE-306 non-public premise still ignores a guarded sibling that shares only a versioned
 * API root after `pathOf` / `parentOf` / `VERSION_SEG_RE` moved into `missing-authentication-helpers.ts` (now `missing-authentication-anon-carriers.ts`).
 *
 * The corpus case is replayed with host carrier text and host-order stamps (as production facts carry them), so the
 * guard's authenticated replay is admitted and the version-root namespace rule is the only rejecter: the same
 * transcript under a real two-segment namespace confirms (clean twin), while an upper-case version segment under the
 * API root must keep rejecting at `missing_non_public_premise`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { RoleName } from '../src/server/oracle-invariants.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'

const CASE_ID = 'r305-c101-w0-missing-auth-uppercase-version-root-namespace-fp'
const TARGET = 'http://127.0.0.1:4400'
const BASE_TS = 1_700_000_000_000

interface PinExchange {
  readonly id: string
  readonly arm: 'control' | 'probe' | 'setup'
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
  readonly responseHeaders?: Record<string, string>
  readonly wireCredentialProvenance?: WireCredentialProvenance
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
  readonly side: string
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

/** The same transcript with every path rewritten (the clean-twin namespace or the pinned version root). */
const withPaths = (c: PinCase, from: string, to: string): PinCase =>
  JSON.parse(JSON.stringify(c).replaceAll(from, to)) as PinCase

function verify(c: PinCase) {
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? personas.get(ex.persona) : undefined
    const startedAt = BASE_TS + (idx + 1) * 100
    const entry: ReceiptTranscriptEntry = {
      exchangeId: ex.id,
      seq: idx + 1,
      op: 'http',
      origin: TARGET,
      startedAt,
      endedAt: startedAt + 12,
      ...(ex.wireCredentialProvenance
        ? { wireCredentialProvenance: ex.wireCredentialProvenance }
        : {}),
      step: {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: {
          handle: p?.handle ?? null,
          role: p?.role ?? null,
          tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never,
          sameSite: null,
        },
        json: JSON.parse(ex.body) as unknown,
        body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        responseHeaders: ex.responseHeaders ?? {},
      },
    }
    return ex.requestJson === undefined ? entry : withHostCarrier(entry)
  })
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
    runId: 'c101-w0-version-root',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

test('C101 W0 pin: upper-case version segment under the API root is not a guarded namespace (rejects)', () => {
  const c = loadPin()
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  const v = verify(c)
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /missing_non_public_premise/)
})

test('C101 W0 pin: lower-case version root rejects the same way', () => {
  const v = verify(withPaths(loadPin(), '/api/V1/', '/api/v1/'))
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /missing_non_public_premise/)
})

test('C101 W0 pin: clean twin under a real two-segment namespace confirms (premise is the only rejecter)', () => {
  const v = verify(withPaths(loadPin(), '/api/V1/', '/api/shop/'))
  assert.equal(v.confirmed, true, v.reason)
})
