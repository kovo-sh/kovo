/**
 * The kernel's dedicated text-export owner-corroboration channel (`terminalImpact.textExportCorroborationExchangeIds`)
 * has a live producer and survives every downstream receipt consumer: the worker chain builder emits it, the worker
 * receipt normalizer unwraps exchange refs in it, the shared citation enumeration carries it (row serialization,
 * persistence, portable export with transcript slices), and the patch-retest replay remaps it onto fresh reads.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { buildPortableCompositeReceiptRecord } from '../src/server/app/export/receipt-export-composite.ts'
import {
  compositeProofReceiptSchema,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  buildReplayedCompositeReceipt,
  createRetestTranscript,
} from '../src/server/remediation/patch-workflow-composite-hops.ts'
import { terminalImpactExchangeIds } from '../src/server/verify/receipt-exchange-ids.ts'
import { normalizeCompositeReceipt, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:9'

function receipt(corroboration?: string[]): CompositeProofReceipt {
  return compositeProofReceiptSchema.parse({
    chainId: 'chain-text-export-corrob',
    terminalVulnClass: 'cross_tenant_read',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/files/export/t-b/report.csv' },
        exchangeIds: ['ex-term'],
        claimedDelta: 'foreign-path export read',
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'foreign-path export read',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: [],
      ...(corroboration ? { textExportCorroborationExchangeIds: corroboration } : {}),
    },
  })
}

function entry(exchangeId: string, arm: 'probe' | 'setup' | 'control'): HostTranscriptEntry {
  return {
    exchangeId,
    origin: ORIGIN,
    timestampMs: 1,
    actorPersona: 'member_b',
    cleanSession: true,
    step: {
      id: exchangeId,
      arm,
      method: 'GET',
      status: 200,
      pathAndQuery: '/files/export/t-b/report.csv',
    },
  } as HostTranscriptEntry
}

describe('text-export corroboration channel wiring', () => {
  it('worker chain builder emits corroboration refs on the dedicated channel (deduped, schema-valid)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-corrob-ctx-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const ctxFile = join(dir, 'context.json')
    writeFileSync(
      ctxFile,
      JSON.stringify({ nonce: 'n', runId: 'run-corrob', targetOrigins: [ORIGIN] }),
    )
    const tokenFile = join(dir, 'token')
    writeFileSync(tokenFile, 'benign-token')
    const env = withEnv({ KOVO_RPC_CONTEXT_FILE: ctxFile, KOVO_RPC_TOKEN_FILE: tokenFile })
    t.after(() => env[Symbol.dispose]())
    const ch = new VerifyContext().chain('chain-text-export-corrob', 'cross_tenant_read')
    await ch.hop(
      'hop_1',
      {
        exchangeIds: ['ex-term'],
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/files/export/t-b/report.csv' },
      },
      () => null,
    )
    const built = ch.build({
      terminalExchangeId: 'ex-term',
      corroboration: [{ exchangeId: 'ex-owner-1' }, 'ex-owner-2', 'ex-owner-2', 'ex-owner-3'],
    })
    assert.deepEqual(built.terminalImpact.textExportCorroborationExchangeIds, [
      'ex-owner-1',
      'ex-owner-2',
      'ex-owner-3',
    ])
    const parsed = compositeProofReceiptSchema.parse(built)
    assert.deepEqual(parsed.terminalImpact.textExportCorroborationExchangeIds, [
      'ex-owner-1',
      'ex-owner-2',
      'ex-owner-3',
    ])
    const bare = ch.build({ terminalExchangeId: 'ex-term' })
    assert.equal('textExportCorroborationExchangeIds' in bare.terminalImpact, false)
  })

  it('worker receipt normalizer unwraps exchange refs on the corroboration channel', () => {
    const out = normalizeCompositeReceipt(
      {
        chainId: 'c',
        terminalVulnClass: 'cross_tenant_read',
        hops: [],
        terminalImpact: {
          terminalHopId: 'hop_1',
          textExportCorroborationExchangeIds: [{ exchangeId: 'ex-owner-1' }, 'ex-owner-2'],
        },
      },
      ORIGIN,
    )
    const ti = out.receipt as { terminalImpact: { textExportCorroborationExchangeIds: unknown } }
    assert.deepEqual(ti.terminalImpact.textExportCorroborationExchangeIds, [
      'ex-owner-1',
      'ex-owner-2',
    ])
  })

  it('shared citation enumeration carries the corroboration channel', () => {
    assert.deepEqual(terminalImpactExchangeIds(receipt(['ex-owner']).terminalImpact), [
      'ex-ctrl',
      'ex-owner',
    ])
    assert.deepEqual(terminalImpactExchangeIds(receipt().terminalImpact), ['ex-ctrl'])
  })

  it('portable export keeps corroboration ids and their transcript slices; legacy records stay unchanged', () => {
    const row = (id: string) => ({
      id,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/files/export/t-b/report.csv',
      personaHandle: 'member_b',
      status: 200,
      mediaType: 'text/csv',
      reqHeaders: {},
      respHeaders: {},
      bodyPreview: 'id,name',
      bodySha256: 'a'.repeat(64),
      durationMs: 1,
      createdAt: 1_700_000_000_000,
    })
    const exchangesById = new Map(['ex-term', 'ex-ctrl', 'ex-owner'].map(id => [id, row(id)]))
    const ctx = { secrets: [], zdr: false, exchangesById } as unknown as Parameters<
      typeof buildPortableCompositeReceiptRecord
    >[1]
    const rec = buildPortableCompositeReceiptRecord({ receipt: receipt(['ex-owner']) }, ctx)
    assert.deepEqual(rec.terminalImpact.textExportCorroborationExchangeIds, ['ex-owner'])
    assert.ok(rec.transcriptSlices.some(s => s.exchangeId === 'ex-owner'))
    const legacy = buildPortableCompositeReceiptRecord({ receipt: receipt() }, ctx)
    assert.equal('textExportCorroborationExchangeIds' in legacy.terminalImpact, false)
    assert.ok(!legacy.transcriptSlices.some(s => s.exchangeId === 'ex-owner'))
  })

  it('patch-retest replay cites the fresh corroboration reads, never stale pre-patch ids', () => {
    const st = createRetestTranscript()
    st.allEntries.push(entry('rt-term', 'probe'), entry('rt-owner', 'setup'))
    st.extraCorrob.push('rt-owner')
    const fresh = buildReplayedCompositeReceipt(receipt(['ex-owner']), st)
    assert.deepEqual(fresh.terminalImpact.textExportCorroborationExchangeIds, ['rt-owner'])

    // No fresh corroboration read: the stale id is absent from the retest transcript and is dropped (fail closed).
    const st2 = createRetestTranscript()
    st2.allEntries.push(entry('rt-term', 'probe'))
    const stale = buildReplayedCompositeReceipt(receipt(['ex-owner']), st2)
    assert.deepEqual(stale.terminalImpact.textExportCorroborationExchangeIds, [])
  })
})
