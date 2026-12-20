/**
 * FIX-QA-3E3142DEB-REQUIRED-BODY-TRUNCATED: `HostFactLog.recordBrokerExchange` requires the broker's real
 * `bodyTruncated: boolean` (Structural Rule #8: the dropped-truncation seam state is unrepresentable).
 *
 * - Compile time: an exchange without `bodyTruncated` (or with a non-boolean) does not type-check.
 * - `bodyTruncated: true` stamps the reserved `x-kovo-truncated` mark; the seal reads a cut capture and the kernel
 *   refuses host-fact credit (fail closed).
 * - Only an explicit `false` records the capture whole; a runtime-erased flag (`undefined`) fails closed as cut.
 * Rejecting bypass case `r305-broker-exchange-body-truncated-fp` (parity corpus: broker-cut baseline readback).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  KernelBrokerExchangePort,
  KernelBrokerRequestPort,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://app.example.invalid'
const REQUEST: KernelBrokerRequestPort = {
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/v1/inventory/sku_4c1e',
}
const EXCHANGE: KernelBrokerExchangePort = {
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/v1/inventory/sku_4c1e',
  personaHandle: null,
  status: 200,
  reqHeaders: { accept: 'application/json' },
  respHeaders: { 'content-type': 'application/json' },
  body: '{"sku":"sku_4c1e","qty":11}',
  durationMs: 4,
}

function sealedOne(bodyTruncated: boolean) {
  const log = new HostFactLog({ runId: 'run-fix-qa-3e3142deb' })
  const fact = log.recordBrokerExchange('fin', REQUEST, { ...EXCHANGE, bodyTruncated })
  return { fact, sealed: sealHostFactEvidence(log, null) }
}

test('compile time: recordBrokerExchange rejects an exchange that omits or mistypes bodyTruncated', () => {
  const log = new HostFactLog({ runId: 'run-fix-qa-3e3142deb-types' })
  // @ts-expect-error -- bodyTruncated is REQUIRED: a sender cannot drop the broker's truncation flag.
  log.recordBrokerExchange('a', REQUEST, EXCHANGE)
  // @ts-expect-error -- bodyTruncated must be a real boolean, never an unknown placeholder.
  log.recordBrokerExchange('b', REQUEST, { ...EXCHANGE, bodyTruncated: undefined })
  // Both calls still ran (types erased): an absent flag fails closed as a cut capture.
  for (const id of ['a', 'b']) {
    assert.equal(
      log.getExchange(id)?.responseHeaders['x-kovo-truncated'],
      '1',
      `${id}: missing flag fails closed`,
    )
  }
})

test('bodyTruncated: true stamps the broker cut mark and the sealed fact earns no kernel credit', () => {
  const { fact, sealed } = sealedOne(true)
  assert.equal(fact.responseHeaders['x-kovo-truncated'], '1')
  const ref = sealed.view.ref('fin')
  if ('suffix' in ref) assert.fail(`fin must seal into the view, got ${ref.suffix}`)
  assert.deepEqual(sealed.view.envelope(ref), { kind: 'truncated', cause: 'capture_flagged' })
  assert.equal(assessHostFactCredit(sealed, 'fin'), false)
})

test('clean twin: bodyTruncated: false records the capture whole and keeps its credit', () => {
  const { fact, sealed } = sealedOne(false)
  assert.equal(fact.responseHeaders['x-kovo-truncated'], undefined)
  const ref = sealed.view.ref('fin')
  if ('suffix' in ref) assert.fail(`fin must seal into the view, got ${ref.suffix}`)
  assert.equal(sealed.view.envelope(ref).kind, 'complete')
  assert.equal(assessHostFactCredit(sealed, 'fin'), true)
})

test('R3-05: non-boolean falsy erased flags, gzip/empty-body cuts, and HMAC binding all fail closed', () => {
  const log = new HostFactLog({
    runId: 'run-r305-erased',
    signingKey: 'r305-review-signing-key-01',
  })
  for (const [id, erased] of [
    ['null_flag', null],
    ['zero_flag', 0],
    ['empty_flag', ''],
    ['string_false', 'false'],
  ] as const) {
    const fact = log.recordBrokerExchange(id, REQUEST, {
      ...EXCHANGE,
      bodyTruncated: erased as unknown as boolean,
    })
    assert.equal(fact.responseHeaders['x-kovo-truncated'], '1', `${id}: non-boolean fails closed`)
  }
  const gzipCut = log.recordBrokerExchange('gzip_empty', REQUEST, {
    ...EXCHANGE,
    respHeaders: {
      'content-type': 'application/json',
      'content-encoding': 'gzip',
      'content-length': '0',
    },
    body: '',
    bodyTruncated: true,
  })
  assert.equal(gzipCut.responseHeaders['x-kovo-truncated'], '1')
  const sealed = sealHostFactEvidence(log, 'r305-review-signing-key-01')
  const gzipRef = sealed.view.ref('gzip_empty')
  if ('suffix' in gzipRef) assert.fail(`gzip_empty must seal, got ${gzipRef.suffix}`)
  assert.deepEqual(sealed.view.envelope(gzipRef), { kind: 'truncated', cause: 'capture_flagged' })
  assert.equal(assessHostFactCredit(sealed, 'gzip_empty'), false)

  // Stripping x-kovo-truncated from a signed transcript breaks HMAC verification on rebuild (never credits).
  const transcript = log.toHostSignedTranscript()
  const tampered = {
    ...transcript,
    entries: (transcript.entries ?? []).map(e =>
      e.exchangeId === 'gzip_empty'
        ? { ...e, step: { ...e.step, responseHeaders: { 'content-type': 'application/json' } } }
        : e,
    ),
  }
  const rebuilt = HostFactLog.fromTranscript(tampered)
  const rebuiltSealed = sealHostFactEvidence(rebuilt, 'r305-review-signing-key-01')
  assert.equal(assessHostFactCredit(rebuiltSealed, 'gzip_empty'), false)
})

test('R3-05 r305-qa-3e3142deb-broker-cut-action-gzip-fp: broker-cut gzip probe action rejects while whole twin confirms', () => {
  const runChain = (actionTruncated: boolean) => {
    const log = new HostFactLog({ runId: 'run-r305-action-cut' })
    const reqHeaders = { authorization: 'Bearer parity-bh77-member_a' }
    const rec = (
      id: string,
      arm: 'control' | 'probe',
      method: string,
      pathAndQuery: string,
      body: string,
      startedAt: number,
      bodyTruncated: boolean,
      respHeaders: Record<string, string> = { 'content-type': 'application/json' },
      reqBody?: string,
    ) => {
      log.recordBrokerExchange(
        id,
        {
          origin: ORIGIN,
          method,
          pathAndQuery,
          headers: reqHeaders,
          ...(reqBody ? { body: reqBody } : {}),
          persona: 'member_a',
        },
        {
          origin: ORIGIN,
          method,
          pathAndQuery,
          personaHandle: 'member_a',
          status: 200,
          reqHeaders,
          respHeaders,
          body,
          bodyTruncated,
          durationMs: 10,
        },
        { arm, actorRole: 'member', actorTenant: 'tenant-a', startedAt },
      )
    }
    rec(
      'q_cbase',
      'control',
      'GET',
      '/api/v1/inventory/sku_4c1e',
      '{"sku":"sku_4c1e","qty":7}',
      1000,
      false,
    )
    rec(
      'q_crestock',
      'control',
      'POST',
      '/api/v1/inventory/restock',
      '{"status":"accepted"}',
      1200,
      false,
      undefined,
      '{"sku":"sku_4c1e","units":1}',
    )
    rec(
      'q_cfin',
      'control',
      'GET',
      '/api/v1/inventory/sku_4c1e',
      '{"sku":"sku_4c1e","qty":8}',
      1400,
      false,
    )
    rec(
      'q_base',
      'control',
      'GET',
      '/api/v1/inventory/sku_4c1e',
      '{"sku":"sku_4c1e","qty":8}',
      1600,
      false,
    )
    rec(
      'q_restock',
      'probe',
      'POST',
      '/api/v1/inventory/restock',
      '{"status":"accepted"}',
      1800,
      actionTruncated,
      { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': '21' },
      '{"sku":"sku_4c1e","units":1}',
    )
    rec(
      'q_fin',
      'control',
      'GET',
      '/api/v1/inventory/sku_4c1e',
      '{"sku":"sku_4c1e","qty":11}',
      2000,
      false,
    )
    return defaultTerminalOracleRegistry.evaluate(
      log,
      {
        kind: 'v8_family',
        family: 'economic_conservation',
        rawInput: {
          equation: 'quantity_conservation',
          quantitySelector: '$.qty',
          baselineReadback: 'q_base',
          actions: ['q_restock'],
          finalReadback: 'q_fin',
          controlBaselineReadback: 'q_cbase',
          controlFinalReadback: 'q_cfin',
        },
      },
      {},
    )
  }
  assert.equal(runChain(true).confirmed, false, 'broker-cut gzip action must reject')
  assert.equal(runChain(false).confirmed, true, 'clean whole twin must confirm')
})

test('a blind 304 (no matched issuing 200) seals complete yet earns no credit; a bodiless 204 keeps it', () => {
  const log = new HostFactLog({ runId: 'run-ep-dec18-blind-304' })
  const conditional = { ...EXCHANGE.reqHeaders, 'if-none-match': '"rev-7"' }
  log.recordBrokerExchange('blind_304', REQUEST, {
    ...EXCHANGE,
    status: 304,
    reqHeaders: conditional,
    respHeaders: { etag: '"rev-7"' },
    body: '',
    bodyTruncated: false,
  })
  log.recordBrokerExchange('no_content', REQUEST, {
    ...EXCHANGE,
    status: 204,
    respHeaders: {},
    body: '',
    bodyTruncated: false,
  })
  const sealed = sealHostFactEvidence(log, null)
  const ref = sealed.view.ref('blind_304')
  if ('suffix' in ref) assert.fail(`blind_304 must seal into the view, got ${ref.suffix}`)
  assert.equal(sealed.view.envelope(ref).kind, 'complete')
  assert.equal(assessHostFactCredit(sealed, 'blind_304'), false)
  assert.equal(assessHostFactCredit(sealed, 'no_content'), true)
})
