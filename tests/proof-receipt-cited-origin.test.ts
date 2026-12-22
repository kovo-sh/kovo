/**
 * Shift-Left R4 Lens 04: `conserved_balance` and `auth_bypass` receipts must reject cross-origin forgery. Every cited
 * exchange's host-stamped `origin` has to equal `receipt.target.origin` (the OOB / timing / webhook receipts already
 * enforce this). Each case replays a corpus TP through `verifyReceipt`: the same-origin clean twin confirms, and moving
 * any one cited exchange (or all of them) to another origin rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { RoleName } from '../src/server/oracle-invariants.ts'

const TARGET = 'http://127.0.0.1:4400'
const FOREIGN = 'http://127.0.0.1:4411'
const BASE_TS = 1_700_000_000_000

interface CorpusExchange {
  id: string
  arm: 'control' | 'probe' | 'setup'
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  op?: string
  evidenceRole?: string
  raceBatchId?: string
  wireCredentialProvenance?: WireCredentialProvenance
  startedAtOffsetMs?: number
  endedAtOffsetMs?: number
  requestHeaders?: Record<string, string>
  requestJson?: unknown
  responseHeaders?: Record<string, string>
}
interface CorpusPersona {
  handle: string
  role: RoleName
  tenant: string
  auth: string
  headerName: string
  headerValue: string
}
interface CorpusCase {
  exchanges: CorpusExchange[]
  personas: CorpusPersona[]
  proofReceipt: {
    vulnClass: string
    targetMethod?: string
    targetPathAndQuery?: string
    claimedDelta: string
    conservedBalance?: { balanceField: string; unitDebit: number }
  }
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase

function parseBody(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}

function verify(c: CorpusCase, originOf: (ex: CorpusExchange) => string) {
  const personas = new Map(c.personas.map(p => [p.handle, p]))
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? personas.get(ex.persona) : undefined
    const startedAt = BASE_TS + (ex.startedAtOffsetMs ?? (idx + 1) * 100)
    const json = parseBody(ex.body)
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      op: ex.op ?? 'http',
      origin: originOf(ex),
      startedAt,
      endedAt: ex.endedAtOffsetMs !== undefined ? BASE_TS + ex.endedAtOffsetMs : startedAt + 12,
      ...(ex.evidenceRole ? { evidenceRole: ex.evidenceRole } : {}),
      ...(ex.raceBatchId ? { raceBatchId: ex.raceBatchId } : {}),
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
        ...(json !== undefined ? { json } : {}),
        body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: {
          ...(p ? { [p.headerName]: p.headerValue } : {}),
          ...(ex.requestHeaders ?? {}),
        },
        responseHeaders: ex.responseHeaders ?? {},
      },
    }
  })
  const pr = c.proofReceipt
  const receipt = buildProofReceipt({
    vulnClass: pr.vulnClass,
    target: {
      origin: TARGET,
      ...(pr.targetMethod ? { method: pr.targetMethod } : {}),
      ...(pr.targetPathAndQuery ? { pathAndQuery: pr.targetPathAndQuery } : {}),
    },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: pr.claimedDelta,
    ...(pr.conservedBalance ? { conservedBalance: pr.conservedBalance } : {}),
  })
  return verifyReceipt(receipt, {
    runId: 'cited-origin-run',
    // Host carrier on request-bodied exchanges (request-key binding).
    entries: entries.map(e => (e.step.requestJson === undefined ? e : withHostCarrier(e))),
    oobEvents: [],
    browserTraces: [],
  })
}

const CASES = [
  { tp: 'race-conserved-balance-tp', rule: 'conserved_balance' },
  { tp: 'auth-bypass-header-tp', rule: 'auth_bypass' },
  // CWE-306 receipts dispatch through `verifyMissingAuthenticationReceipt` ahead of the denied-control verifier.
  { tp: 'missing-auth-upload-persisted-tp', rule: 'auth_bypass' },
] as const

for (const { tp, rule } of CASES) {
  test(`${rule}: same-origin clean twin (${tp}) confirms`, () => {
    const v = verify(loadCase(tp), () => TARGET)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rule, rule)
  })

  test(`${rule} (${tp}): every cited exchange on a foreign origin is rejected as cross-origin forgery`, () => {
    const v = verify(loadCase(tp), () => FOREIGN)
    assert.equal(v.confirmed, false)
    assert.equal(v.rule, rule)
    assert.match(v.reason, /origin does not match the receipt target/)
  })

  test(`${rule} (${tp}): any single cited exchange on a foreign origin is rejected`, () => {
    const c = loadCase(tp)
    for (const off of c.exchanges) {
      const v = verify(c, ex => (ex.id === off.id ? FOREIGN : TARGET))
      assert.equal(v.confirmed, false, `${off.id} on a foreign origin must not confirm`)
      assert.match(
        v.reason,
        new RegExp(`Cited exchange ${off.id} origin does not match the receipt target`),
      )
    }
  })

  test(`${rule} (${tp}): origin comparison is normalized (trailing slash / host case are the same origin)`, () => {
    const v = verify(loadCase(tp), () => `${TARGET.toUpperCase().replace('HTTP://', 'http://')}/`)
    assert.equal(v.confirmed, true, v.reason)
  })
}
