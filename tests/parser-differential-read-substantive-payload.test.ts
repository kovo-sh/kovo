// @kernel @fixes BH62
/**
 * A parser_differential read confirms only on a substantive variant payload. Digest inequality alone never stands in:
 * hydration always fills a record digest, so a 2xx denial envelope or an empty 2xx body differs from the denied
 * control's digest without returning any protected data. A genuine data-bearing variant still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh62-parser-differential-payload-key-0123456789abcdef'
const ACTOR = {
  handle: 'member_a',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  ts: number,
  resp: { json?: unknown; body?: string },
  requestHeaders: Record<string, string>,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    status,
    actor: ACTOR,
    route: '/admin/report',
    pathAndQuery: '/admin/report',
    requestHeaders,
    ...resp,
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: `${ACTOR.role} (${ACTOR.tenant})`,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const evaluate = (entries: HostTranscriptEntry[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'parser_cache_differential',
      rawInput: {
        mode: 'parser_differential',
        differentialKind: 'header_normalization',
        differentialFeature: 'gateway_vs_origin_parse',
        impactKind: 'read',
        cleanControl: 'pd-ctrl',
        differentialProbe: 'pd-probe',
      },
    },
    { signingKey: SIGNING_KEY },
  )

const ctrl = entry('pd-ctrl', 'control', 403, 1_000, { json: { error: 'forbidden' } }, {})
const probe = (resp: { json?: unknown; body?: string }, extra: Partial<HostTranscriptEntry> = {}) =>
  entry('pd-probe', 'probe', 200, 2_000, resp, { 'x-original-url': '/admin/report' }, extra)

test('a 2xx denial envelope whose digest differs from the control never confirms', () => {
  const res = evaluate([ctrl, probe({ json: { data: null, errors: [{ message: 'denied' }] } })])
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /differential_read_missing_substantive_data/)
})

test('an empty 2xx body never confirms on its fabricated digest', () => {
  const res = evaluate([ctrl, probe({ body: '' })])
  assert.equal(res.confirmed, false, res.reason)
})

test('a whitespace-only, capability-carrying empty or bare scalar 2xx body never confirms', () => {
  const variants: Array<[string, HostTranscriptEntry]> = [
    ['whitespace', probe({ body: '  \n\t ' })],
    ['capability', probe({ body: '' }, { consumedCapabilities: ['cap:session:member-a'] })],
    ['boolean', probe({ json: true, body: 'true' })],
    ['number', probe({ json: 0, body: '0' })],
  ]
  for (const [name, p] of variants) {
    const res = evaluate([ctrl, p])
    assert.equal(res.confirmed, false, `${name}: ${res.reason}`)
  }
})

test('a data-bearing variant of the same denied request still confirms', () => {
  const res = evaluate([ctrl, probe({ json: { report: 'quarterly totals', rows: [1, 2, 3] } })])
  assert.equal(res.confirmed, true, res.reason)
})
