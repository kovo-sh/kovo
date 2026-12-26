// @kernel
/**
 * Protocol entry codec split: `support/protocol-entry-codec.ts` holds the entry codec that lived in
 * `invariants/victim-setup-idor.ts`, and the old module re-exports the same functions, so no verdict moves.
 *
 * The FP pin and its TP twin replay one corpus chain end to end. They differ only in the refused control's request
 * record: a repeated `json` argument member (two readings, so the control binds nothing) against one reading.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import * as victimSetup from '../src/server/kernel/invariants/victim-setup-idor.ts'
import * as codec from '../src/server/kernel/support/protocol-entry-codec.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app-a.test'
const SIGNING_KEY = 'kernel-protocol-codec-split-key-0123456789'
const PIN = 'r305-aks-w0-protocol-codec-split-fp'
const ONE_READING = '{"json":{"id":"note_protected_1","content":"Tampered by user_b"}}'

interface PinCase {
  readonly personas: ReadonlyArray<{
    readonly handle: string
    readonly roleLabel: string
    readonly role: 'member'
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }>
  readonly composite: {
    readonly chainId: string
    readonly terminalVulnClass: string
    readonly attackerPersonas: string[]
    readonly terminalExchangeId: string
    readonly preChainControlIds: string[]
    readonly postChainReadbackIds: string[]
    readonly claimedDelta: string
    readonly causalEdges: CompositeProofReceipt['causalEdges']
  }
  readonly exchanges: ReadonlyArray<{
    readonly id: string
    readonly arm: ImpactStep['arm']
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string
    readonly requestJson: unknown
    readonly status: number
    readonly responseHeaders: Record<string, string>
    readonly body: string
  }>
}

const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN}.json`, import.meta.url), 'utf8'),
) as PinCase

/** The pin's signed transcript; `controlRequest` replaces the refused control's recorded request. */
function transcriptOf(controlRequest?: unknown): HostTranscriptEntry[] {
  return pin.exchanges.map((ex, i) => {
    const p = pin.personas.find(q => q.handle === ex.persona)!
    const isControl = pin.composite.preChainControlIds.includes(ex.id)
    const step: ImpactStep = {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      status: ex.status,
      route: ex.pathAndQuery,
      pathAndQuery: ex.pathAndQuery,
      actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: 'bearer', sameSite: null },
      json: JSON.parse(ex.body),
      body: ex.body,
      requestJson: isControl && controlRequest !== undefined ? controlRequest : ex.requestJson,
      requestHeaders: { [p.headerName]: p.headerValue },
      responseHeaders: ex.responseHeaders,
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id,
      step,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + i * 250,
      actorPersona: p.handle,
      actorRoleLabel: p.roleLabel,
      cleanSession: true,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
}

const byId = (entries: readonly HostTranscriptEntry[], id: string): HostTranscriptEntry =>
  entries.find(e => e.exchangeId === id)!

function verify(entries: HostTranscriptEntry[]) {
  const c = pin.composite
  const hop = (hopId: string, exchangeId: string): CompositeProofReceipt['hops'][number] => {
    const { method, pathAndQuery } = pin.exchanges.find(e => e.id === exchangeId)!
    return {
      hopId,
      surface: 'http',
      target: { origin: ORIGIN, method, pathAndQuery },
      exchangeIds: [exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: c.claimedDelta,
      producedCapabilities: [],
      consumedCapabilities: [],
    }
  }
  const receipt: CompositeProofReceipt = {
    chainId: c.chainId,
    terminalVulnClass: c.terminalVulnClass,
    hops: [hop('hop_1', 'hop1_ex'), hop('hop_2', c.terminalExchangeId)],
    causalEdges: c.causalEdges,
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: c.terminalExchangeId,
      claimedImpact: c.claimedDelta,
      summary: c.claimedDelta,
      preChainControlExchangeIds: c.preChainControlIds,
      postChainReadbackExchangeIds: c.postChainReadbackIds,
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: c.attackerPersonas,
  })
}

const bindsProbe = (entries: readonly HostTranscriptEntry[]): boolean =>
  codec.isBoundProtocolSemanticDenial(byId(entries, 'hop2_ctl'), byId(entries, 'hop2_prb'), {
    termAuthd: true,
    termMintedCred: false,
    hasVerifiedTermEdge: true,
    samePrincipal: true,
    allowSiblingIdTokens: new Set(['note_7e3b1d']),
    isDynamicResourceIdSegment: seg => seg.startsWith('note_'),
  })

test(`FP pin: ${PIN} rejects a refused control whose request repeats its argument member`, () => {
  const entries = transcriptOf()
  assert.equal(codec.entryRequestBody(byId(entries, 'hop2_ctl')).kind, 'unreadable')
  assert.equal(bindsProbe(entries), false)
  const v = verify(entries)
  assert.equal(v.confirmed, false)
})

test(`TP twin: ${PIN} confirms once the same refused control has one reading`, () => {
  const entries = transcriptOf(ONE_READING)
  assert.equal(codec.entryRequestBody(byId(entries, 'hop2_ctl')).kind, 'pre_parsed')
  assert.equal(bindsProbe(entries), true)
  const v = verify(entries)
  assert.equal(v.confirmed, true, v.reason)
})

test('codec parity: the old module re-exports the very functions of the codec module', () => {
  assert.equal(victimSetup.decodeEntryRequest, codec.decodeEntryRequest)
  assert.equal(victimSetup.decodeEntryResponse, codec.decodeEntryResponse)
  assert.equal(victimSetup.effectiveProtocolControlStatus, codec.effectiveProtocolControlStatus)
  assert.equal(victimSetup.hasTypedProtocolErrorCode, codec.hasTypedProtocolErrorCode)
  assert.equal(victimSetup.isBoundProtocolSemanticDenial, codec.isBoundProtocolSemanticDenial)
  assert.equal(victimSetup.isEntryReadOperation, codec.isEntryReadOperation)
  assert.equal(victimSetup.isProtocolSucceedingEntry, codec.isProtocolSucceedingEntry)
  assert.equal(victimSetup.isStructuredEnvelopeTransport, codec.isStructuredEnvelopeTransport)
  assert.equal(victimSetup.protocolControlArgsMatch, codec.protocolControlArgsMatch)
})

test('codec parity: request body custody keeps its four readings', () => {
  const probe = byId(transcriptOf(), 'hop2_prb')
  const withRequest = (request: Partial<ImpactStep>): HostTranscriptEntry => ({
    ...probe,
    step: { ...probe.step, requestJson: undefined, ...request },
  })
  const wire = codec.entryRequestBody(
    withRequest({ requestBody: ONE_READING, requestJson: { json: { id: 'note_other' } } }),
  )
  assert.deepEqual(wire, {
    kind: 'wire',
    text: ONE_READING,
    json: JSON.parse(ONE_READING),
    repeatsKey: false,
  })
  assert.deepEqual(codec.entryRequestBody(withRequest({ requestJson: { id: 7 } })), {
    kind: 'pre_parsed',
    record: { id: 7 },
  })
  assert.equal(codec.entryRequestBody(withRequest({})).kind, 'none')
  assert.equal(
    codec.entryRequestBody(withRequest({ requestJson: { id: 2 ** 60 } })).kind,
    'unreadable',
  )
  const repeated = withRequest({ requestBody: '{"id":1,"id":2}' })
  assert.equal(codec.entryRequestJson(repeated), null)
})
