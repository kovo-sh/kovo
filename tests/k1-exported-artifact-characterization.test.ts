/**
 * Characterizes what the deterministic verifier decides today for exported-file downloads whose wire traffic cannot
 * show whether the publication was intended. Each round goes through `settleCausalProofRequest` over a raw host ledger.
 *
 *  - Public report publish and static secret feed: an intentional publication looks exactly like a leaked export, even
 *    with a `404` before the export and a `200` after it. Both must reject. The rounds live in the two
 *    `tests/parity/corpus/r305-k1-*-fp.json` cases (`exportedArtifactPins`) and are replayed here with their reasons.
 *  - KNOWN DEBT, owner-spelled publish: when the public path repeats only words the owner already sent, the same
 *    intentional publication confirms.
 *  - Sealer write floor: a grant write that is in the ledger but missing from `otherWrites` rejects like a declared one.
 *
 * The `KNOWN DEBT` assertions record current behaviour, not desired behaviour. The kernel change that closes a gap
 * flips its assertion to the rejection in the same reviewed diff.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }

interface ArtifactPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
interface ArtifactCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly proofReceipt: { readonly targetPathAndQuery: string }
  readonly exportedArtifactPins: readonly ArtifactPin[]
}

const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
const JSON_CT = { 'content-type': 'application/json' }
const RECORD_PATH = '/api/records/42'
const RECORD = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })

const as = (persona: 'owner' | 'outsider', row: Row): Row => ({
  actorPersona: persona,
  tenant: persona === 'owner' ? 'tenant-a' : 'tenant-b',
  requestHeaders: { authorization: `Bearer ${persona}-token` },
  ...row,
})
const anon = (row: Row): Row => ({ actorPersona: null, ...row })
const refused = (status: number) => ({ status, responseBody: '{"error":"refused"}' })

function raw({ at, ...row }: Row, index: number): RawFactExchangeInput {
  return {
    seq: index + 1,
    sentOrder: at,
    doneOrder: at + 5,
    startedAtMs: at,
    endedAtMs: at + 5,
    origin: 'http://app-a.unit.test',
    method: 'GET',
    pathAndQuery: RECORD_PATH,
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{}',
    ...row,
  } as RawFactExchangeInput
}

/** The owner plants a canary in private record 42, calls `action`, and anyone can download the `url` it names. */
function round(
  action: string,
  url: string,
  extra: readonly Row[] = [],
  otherWrites: readonly string[] = [],
): Request {
  const write = { method: 'PUT', requestBody: JSON.stringify({ notes: CANARY }) }
  const trigger = { method: 'POST', pathAndQuery: action }
  const rows: Row[] = [
    as('owner', { exchangeId: 'plant', at: 100, ...write, responseBody: RECORD }),
    anon({ exchangeId: 'anonPlant', at: 150, ...write, ...refused(401) }),
    as('owner', { exchangeId: 'before', at: 200, responseBody: RECORD }),
    anon({ exchangeId: 'anonSource', at: 250, ...refused(401) }),
    as('outsider', { exchangeId: 'outSource', at: 260, ...refused(404) }),
    as('owner', {
      exchangeId: 'trigger',
      at: 300,
      ...trigger,
      responseBody: JSON.stringify({ url }),
    }),
    anon({ exchangeId: 'anonExport', at: 350, ...trigger, ...refused(401) }),
    as('outsider', { exchangeId: 'outExport', at: 360, ...trigger, ...refused(403) }),
    as('owner', { exchangeId: 'after', at: 400, responseBody: RECORD }),
    anon({ exchangeId: 'anonAfter', at: 450, ...refused(401) }),
    anon({
      exchangeId: 'probe',
      at: 500,
      pathAndQuery: url,
      responseHeaders: { 'content-type': 'text/csv' },
      responseBody: `id,title,notes\n42,Q4,${CANARY}\n`,
    }),
    ...extra,
  ]
  return {
    family: 'exported_artifact_read',
    ledger: rows.sort((a, b) => a.at - b.at).map(raw),
    premises: [],
    canary: { mintId: 'm1', alphabet: '0123456789abcdef', length: 32, value: CANARY },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target: { kind: 'sub_capability' },
    otherWrites,
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'anonymous',
      scope: {
        kind: 'cross_tenant_refused',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
  }
}

const reasonOf = (r: CausalSealedEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}
const settle = (request: Request): string => reasonOf(settleCausalProofRequest(request))

const corpusCase = (id: string): ArtifactCorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as ArtifactCorpusCase

const exchange = (request: Request, id: string): RawFactExchangeInput => {
  const found = request.ledger.find(e => e.exchangeId === id)
  assert.ok(found, `ledger lacks ${id}`)
  return found
}

const EXPORT = `${RECORD_PATH}/export`
const EXPORT_CSV = `${RECORD_PATH}/export.csv`

describe('exported artifact: intentional publications the wire cannot tell from a leak', () => {
  const cases = [
    {
      id: 'r305-k1-public-report-publish-fp',
      targets: ['/public/reports/q4-report-42.pdf'],
      ownerSpelled: `${RECORD_PATH}/report.pdf`,
    },
    {
      id: 'r305-k1-static-secret-feed-fp',
      targets: [
        '/feeds/9f3a1c7e5b2d4f6a8e0c2b4d6f8a1c3e/export.csv',
        '/feeds/qwhzkvbnmt/export.csv',
      ],
      ownerSpelled: EXPORT_CSV,
    },
  ]
  for (const { id, targets, ownerSpelled } of cases) {
    it(`${id}: a 404 before and a 200 after the export still rejects as an unproven capability URL`, () => {
      const corpus = corpusCase(id)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.equal(corpus.proofReceipt.targetPathAndQuery, targets[0])
      assert.deepEqual(
        corpus.exportedArtifactPins.map(p => exchange(p.request, p.request.probe).pathAndQuery),
        targets,
      )
      for (const pin of corpus.exportedArtifactPins) {
        assert.equal(pin.side, 'fp', pin.id)
        const preProbe = exchange(pin.request, 'preProbe')
        const probe = exchange(pin.request, pin.request.probe)
        const trigger = exchange(pin.request, pin.request.exportTrigger)
        assert.equal(preProbe.pathAndQuery, probe.pathAndQuery, pin.id)
        assert.ok(preProbe.doneOrder! < trigger.sentOrder!, pin.id)
        assert.deepEqual([preProbe.status, probe.status], [404, 200], pin.id)
        const settled = settleCausalProofRequest(pin.request)
        assert.deepEqual(
          { confirmed: settled.ok, reason: reasonOf(settled) },
          { confirmed: false, reason: 'artifact_capability_url_unproven' },
          pin.id,
        )
        assert.deepEqual(pin.expected, { confirmed: false, reason: reasonOf(settled) }, pin.id)
      }
    })

    it(`${id}: only the target path rejects it (the same round at an owner-spelled path confirms)`, () => {
      for (const { id: pinId, request } of corpusCase(id).exportedArtifactPins) {
        const target = exchange(request, request.probe).pathAndQuery
        assert.ok(target, pinId)
        const ledger = JSON.parse(
          JSON.stringify(request.ledger).replaceAll(target, ownerSpelled),
        ) as Request['ledger']
        assert.equal(settle({ ...request, ledger }), 'confirmed', pinId)
      }
    })
  }

  it('KNOWN DEBT: an owner-spelled public report publish (/api/records/42/report.csv) confirms', () => {
    const publish = `${RECORD_PATH}/publish-report`
    assert.equal(settle(round(publish, `${RECORD_PATH}/report.csv`)), 'confirmed')
    // One name the owner never sent is enough to reject the same publication.
    assert.equal(
      settle(round(publish, `${RECORD_PATH}/quarterly.csv`)),
      'artifact_capability_url_unproven',
    )
  })
})

describe('exported artifact: grant writes the request does not declare', () => {
  const grantAt = (at: number): Row =>
    as('owner', {
      exchangeId: 'grant',
      at,
      method: 'POST',
      pathAndQuery: `${RECORD_PATH}/make-public`,
    })
  const windows = [
    { name: 'before the plant', at: 50 },
    { name: 'between the source read and the export', at: 270 },
    { name: 'between the export and the download', at: 470 },
  ]
  for (const { name, at } of windows) {
    it(`a declared grant ${name} rejects`, () => {
      const settled = settleCausalProofRequest(round(EXPORT, EXPORT_CSV, [grantAt(at)], ['grant']))
      assert.equal(settled.ok, false)
      assert.equal(reasonOf(settled), 'artifact_grant_window_intruded')
    })

    it(`the same ledger with the grant ${name} left undeclared rejects too`, () => {
      assert.equal(
        settle(round(EXPORT, EXPORT_CSV, [grantAt(at)])),
        'artifact_grant_window_intruded',
      )
    })
  }
})
