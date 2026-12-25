/**
 * Proof (QA bug-hunt 7243fdf82, recall-6a655a0f68): the JSON-RPC reply fold (`foldRpcReply`, `any_member`) reports
 * `hasSubstantiveData` when ANY batch item was served (c60-0a80a4e2f2 keeps that for the kernel publicness stage). The
 * Tier 2 lead selector and the thin wire read `servesAnonymously` for the whole exchange, so an anonymous batch
 * `[record.get(target) -> typed -32001 refusal, notice.list() -> public result]` marked the target public and vetoed a
 * true member-served leak. Both now read the per-call scope (`servesProbeAnonymously`). Clean twins keep the veto: the
 * anonymous batch served the target, a served sibling names it, or the refusal is an untyped server error.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { decodeJsonRpcResponse } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { probedObjectServedAnonymously } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410/'
const PATH = '/rpc'
const JSON_CT = { 'content-type': 'application/json' }
const REQ = JSON.stringify([
  { jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 'rec-7f3a' } },
  { jsonrpc: '2.0', id: 2, method: 'notice.list', params: {} },
])
const RECORD = { id: 'rec-7f3a', title: 'tenant-a settings' }
const NOTICES = [{ id: 'n-1', text: 'maintenance window' }]
const served = (id: number, result: unknown) => ({ jsonrpc: '2.0', id, result })
const refused = (id: number, code: number) => ({
  jsonrpc: '2.0',
  id,
  error: { code, message: 'Forbidden' },
})
const PROBE_REPLY = JSON.stringify([served(1, RECORD), served(2, NOTICES)])
const ANON_REFUSED = JSON.stringify([refused(1, -32001), served(2, NOTICES)])

const fact = (id: string, persona: string | null, body: string, seq: number): KisFact => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: PATH,
  status: 200,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? 'member' : null,
  isAnonymous: persona === null,
  requestHeaders: JSON_CT,
  requestBody: REQ,
  responseHeaders: JSON_CT,
  responseBody: body,
})

function capsule(id: string, anonReply: string): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [fact(`${id}-prb`, 'member_a', PROBE_REPLY, 0), fact(`${id}-anon`, null, anonReply, 1)],
    personas: [],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      rejectedBy: 'missing_role_restriction_premise',
      reason: 'missing_role_restriction_premise',
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const publicVeto = (anonReply: string): boolean => {
  const { snapshot } = capsule('k', anonReply)
  return probedObjectServedAnonymously(snapshot, snapshot.facts[0]!)
}
const anonDrops = (rows: readonly SealedKisRow[]): number =>
  selectWireLeads({ rows, confirmed: [] }).drops.get('operation_anon_2xx') ?? 0

describe('JSON-RPC batch: a public sibling served beside a refused target is no public sighting of the target', () => {
  test('the codec fold still reads any served item as substance (c60-0a80a4e2f2 unchanged)', () => {
    const d = decodeJsonRpcResponse(
      { status: 200, headers: JSON_CT, bodyText: ANON_REFUSED, json: JSON.parse(ANON_REFUSED) },
      {
        overflowTotal: null,
        calls: ['1', '2'].map(rpcIdKey => ({
          kind: 'call' as const,
          method: 'm',
          opId: 'jsonrpc:m',
          rpcIdKey,
        })),
      },
    )
    assert.notEqual(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })

  test('thin wire: the typed-refused target call scopes the anonymous serve out', () => {
    assert.equal(publicVeto(ANON_REFUSED), false)
  })

  test('lead selector: the member-served leak is admitted, not dropped as operation_anon_2xx', () => {
    assert.equal(anonDrops([capsule('k', ANON_REFUSED)]), 0)
  })

  test('clean twins keep the anonymous public veto', () => {
    const twins: Record<string, string> = {
      'anon served the target too': PROBE_REPLY,
      'untyped server error on the target': JSON.stringify([
        refused(1, -32603),
        served(2, NOTICES),
      ]),
      'served sibling names the target': JSON.stringify([
        refused(1, -32001),
        served(2, [{ id: 'n-1', ref: 'rec-7f3a' }]),
      ]),
      'uncorrelated reply ids': JSON.stringify([refused(1, -32001), served(9, NOTICES)]),
    }
    for (const [name, reply] of Object.entries(twins)) {
      assert.equal(publicVeto(reply), true, name)
      assert.equal(anonDrops([capsule('k', reply)]), 1, name)
    }
  })

  test("another capsule's anonymous serve of the target still poisons a scoped-out row", () => {
    const other = capsule('o', PROBE_REPLY)
    assert.equal(anonDrops([capsule('k', ANON_REFUSED), other]), 2)
  })
})
