/**
 * R3-05 live clean-twin FP_P0 (Rung 1, <5s, `$0`, loopback-free): the C68-W2-K2 `parent_entity_read_gate` premise and its
 * C88 W1-K1 wire-entity lineage are RETIRED. End to end through the REAL ledger (`LiveRoleDenialLedger`), witness port,
 * prove-host RBAC settlement and the kernel, the shape that used to confirm (an owner create-mint of `E` before the round,
 * the member's parent 403 / alive / re-denial sandwich, a served child read, an anonymous child denial) never binds a
 * live premise and never confirms: a 403 on a path-prefix parent route proves no role guard on a distinct child route
 * (an intentionally member-readable child is wire-identical to an unguarded one).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://127.0.0.1:4388'
const E = 'doc_7c41e9'
const PARENT = `/api/documents/${E}`
const FILE = `${PARENT}/file`
const PDF =
  '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  '% statement tenant-a quarterly ledger 95000\ntrailer << /Root 1 0 R >>\n%%EOF\n'
const ME = { id: 'usr-member-9', email: 'member@example.test' }
const CUSTODY: Readonly<Record<string, readonly string[]>> = {
  owner: ['owner@example.test'],
  member: ['member@example.test'],
}
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
const JSON_HDR = { 'content-type': 'application/json' }
const PDF_HDR = { 'content-type': 'application/pdf' }

const META = `${PARENT}/meta`
/** Primary id server-minted by the owner's attachment create under `E` (never in any request): the custody leaf. */
const ATT = 'att_5f19c0a7e2'
const META_BODY = JSON.stringify({ document: E, attachment: { id: ATT, pages: 12 } })

interface Twin {
  /** The parent's child the round reads: structured JSON metadata or the binary file. */
  readonly child: 'meta' | 'file'
  /** Record the owner create-mint witnesses of `E` and its attachment before the round. */
  readonly create: boolean
  /** Record the owner upload witness of the PDF under `E` (the ledger pairs the member's replay of the same body). */
  readonly upload: boolean
  /** The member child read in the round: served (former vulnerable shape) or denied (clean twin). */
  readonly probeStatus: 200 | 403
}
/** The shape the retired C88 W1-K1 lineage used to confirm: an owner-minted `E`, a parent 403 sandwich, a served child. */
const FORMER_TP: Twin = { child: 'meta', create: true, upload: false, probeStatus: 200 }

function roundEx(
  exchangeId: string,
  seq: number,
  actorPersona: string,
  path: string,
  status: number,
  body: string,
  headers: Record<string, string>,
  roleTag?: string,
): RecordedProveExchange {
  const anon = actorPersona === 'anonymous'
  const json = headers['content-type'] === 'application/json' ? JSON.parse(body) : undefined
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: { accept: 'application/json' },
    requestBody: undefined,
    requestJson: undefined,
    status,
    responseHeaders: headers,
    responseBody: body,
    responseJson: json,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (infoOf(actorPersona).role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

async function settle(twin: Twin) {
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
  const factSeq = new Map<string, number>()
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) => {
    factSeq.set(id, factSeq.size + 1)
    const ex: LiveRoleDenialExchange = {
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: PARENT,
      status: 200,
      credKey: who,
      tenant: 'tenant-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify({ id: E, title: 'q3' }),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}`, factLogSeq: factSeq.size }),
      ...o,
    }
    ledger.recordExchange(ex)
  }
  const denied = { status: 403, responseBody: '{"error":"forbidden"}' }
  if (twin.create) {
    const create = { method: 'POST', pathAndQuery: '/api/documents', requestBody: '{"title":"q3"}' }
    const minted = JSON.stringify({ id: E, title: 'q3' })
    live('w-create-own', 'owner', { ...create, status: 201, responseBody: minted })
    live('w-create-mem', 'member', { ...create, ...denied })
    const attach = {
      method: 'POST',
      pathAndQuery: `${PARENT}/attachments`,
      requestBody: '{"pages":12}',
    }
    const att = JSON.stringify({ id: ATT, pages: 12 })
    live('w-att-own', 'owner', { ...attach, status: 201, responseBody: att })
    live('w-att-mem', 'member', { ...attach, ...denied })
    // The member's first post-denial self read: the ledger pairs it as the create witness's alive leg.
    live('w-create-alive', 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(ME) })
  }
  if (twin.upload) {
    const upload = { method: 'PUT', pathAndQuery: FILE, responseBody: '{"ok":true}' }
    const pdfReq = { accept: 'application/json', 'content-type': 'application/pdf' }
    live('w-up-own', 'owner', { ...upload, requestHeaders: pdfReq, requestBody: PDF })
    live('w-up-mem', 'member', { ...upload, ...denied, requestHeaders: pdfReq, requestBody: PDF })
  }
  live('w-own', 'owner', {})
  live('w-mem', 'member', denied)
  live('w-alive', 'member', { pathAndQuery: '/api/me', responseBody: JSON.stringify(ME) })
  const [path, body, hdr] =
    twin.child === 'meta' ? [META, META_BODY, JSON_HDR] : [FILE, PDF, PDF_HDR]
  const round: RecordedProveExchange[] = [
    roundEx('r-priv', 1, 'owner', path, 200, body, hdr, 'privilegedControl'),
    twin.probeStatus === 200
      ? roundEx('r-probe', 2, 'member', path, 200, body, hdr, 'probe')
      : roundEx('r-probe', 2, 'member', path, 403, '{"error":"forbidden"}', JSON_HDR, 'probe'),
    roundEx('r-redeny', 3, 'member', PARENT, 403, '{"error":"forbidden"}', JSON_HDR),
    roundEx('r-anon', 4, 'anonymous', path, 401, '{"error":"unauthenticated"}', JSON_HDR),
  ]
  const roleWitnesses = createRoleWitnessPort(ledger)
  const counters = new Map<string, number>()
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses,
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string) => void counters.set(k, (counters.get(k) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: id => {
        const hop = round.find(e => e.exchangeId === id)
        return hop ? 1_000 + hop.seq : (factSeq.get(id) ?? null)
      },
      memberAlive: { kind: 'unavailable', reason: 'test_ledger_alive' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )
  return {
    out,
    counters,
    live: counters.get('coding_prove.rbac.live_denial_witness_recorded') ?? 0,
  }
}

describe('retired parent_entity_read_gate: prove-host RBAC settlement never confirms a child read', () => {
  it('former TP: a parent 403 sandwich + owner-minted E binds no live premise and rejects', async () => {
    const { out, live, counters } = await settle(FORMER_TP)
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.equal(live, 0, 'no live parent-gate premise is recorded')
    assert.equal(counters.get('coding_prove.rbac.member_alive_probe.seam_unavailable'), undefined)
  })

  it('former binary TP: an owner upload of the bytes under E binds no live premise and rejects', async () => {
    const { out, live } = await settle({ ...FORMER_TP, child: 'file', upload: true })
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    assert.equal(live, 0)
  })

  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('clean twin: the child read is denied -> rejected (0 FP)', async () => {
    const { out } = await settle({ ...FORMER_TP, probeStatus: 403 })
    assert.equal(out.confirmed, false)
  })
})
