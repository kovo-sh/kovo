// @kernel @fixes c60-def5d72353
/**
 * c60-def5d72353 (QA 8222489f9 n6): the pre-delivery absence check of `webhookReadbackBound` is universal over every
 * identical pre-probe baseline. One stale baseline lacking the id must not bind it while another identical pre-probe
 * readback already served the record (a pre-existing record, not a delivery effect); the clean twin whose baselines all
 * lack the id still binds, and receipt order of the baselines never matters.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'

const CASE_ID = 'r305-c60-08da60764a-review-webhook-nonjson-baseline-fk-fp'
const ORIGIN = 'http://127.0.0.1:4410'
const BASE_TS = 1_700_000_000_000

interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  startedAtOffsetMs: number
  endedAtOffsetMs: number
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { exchanges: CorpusExchange[] }
const [base, ctl, probe, readback] = corpus.exchanges as [
  CorpusExchange,
  CorpusExchange,
  CorpusExchange,
  CorpusExchange,
]

const parse = (body: string): unknown => {
  try {
    return JSON.parse(body)
  } catch {
    return undefined
  }
}

function stepOf(
  ex: CorpusExchange,
  over: { id?: string; body?: string; at?: number } = {},
): ImpactStep {
  const body = over.body ?? ex.body
  const json = parse(body)
  const start = over.at ?? ex.startedAtOffsetMs
  return {
    id: over.id ?? ex.id,
    arm: ex.arm,
    method: ex.method,
    route: ex.pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actor: {
      handle: ex.persona,
      role: ex.persona ? 'member' : null,
      tenant: ex.persona ? 'tenant-a' : null,
      auth: ex.persona ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(json !== undefined ? { json } : {}),
    body,
    ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    requestHeaders: {},
    responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
    origin: ORIGIN,
    startedAt: BASE_TS + start,
    endedAt: BASE_TS + start + 20,
  }
}

const ABSENT = '{"data":[]}'
const bound = (steps: ImpactStep[]): boolean => {
  const probeIndex = steps.findIndex(s => s.arm === 'probe')
  const controlIndex = steps.findIndex(s => s.arm === 'control' && s.method === 'POST')
  return webhookReadbackBound(
    citedSteps(steps),
    controlIndex,
    probeIndex,
    steps[probeIndex]!.requestJson,
  )
}
/** The control, two identical baselines (bodies `first` at t=130, `second` at t=160), then probe and readback. */
const transcript = (
  first: string,
  second: string,
  order: 'time' | 'reversed' = 'time',
): ImpactStep[] => {
  const baselines = [
    stepOf(base, { id: 'b1', body: first, at: 130 }),
    stepOf(base, { id: 'b2', body: second, at: 160 }),
  ]
  if (order === 'reversed') baselines.reverse()
  return [stepOf(ctl), ...baselines, stepOf(probe), stepOf(readback)]
}

describe('c60-def5d72353: pre-delivery absence holds over every identical pre-probe baseline', () => {
  it('clean twin: every baseline lacks the id, so the delivered record binds', () => {
    assert.equal(bound(transcript(ABSENT, ABSENT)), true)
  })

  it('a stale absent baseline never outvotes a later pre-probe readback that already served the record', () => {
    assert.equal(bound(transcript(ABSENT, readback.body)), false)
    assert.equal(bound(transcript(ABSENT, readback.body, 'reversed')), false)
  })

  it('a pre-probe readback serving the id in any body plane vetoes, even one that is not a JSON record plane', () => {
    assert.equal(bound(transcript(readback.body, ABSENT)), false)
    assert.equal(bound(transcript(ABSENT, `<pre>${readback.body}</pre>`)), false)
  })
})
