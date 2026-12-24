/**
 * pmr-c7ee012a2df2 / pmr-e7fe66614c28: the Tier 2 selector / thin-wire scope of an anonymous JSON-RPC batch
 * (`anonBatchWithholdsProbedCalls`) is the kernel's own call-scoped veto (`jsonRpcBatchVetoScopedOut`), never a
 * second reading. Each clean twin below is a public sighting of the probe's object the drifted copy scoped out:
 *   - the object-read call served to anonymous, only the parameterless sibling typed-refused (pmr-e7fe66614c28);
 *   - an encoded mention of the object in a served sibling, or an exchange-level link header naming it (pmr-c7ee012a2df2).
 * The true positive (target call typed-refused, unrelated sibling served) still scopes out.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { anonBatchWithholdsProbedCalls } from '../src/server/verify/policy-corroboration/jsonrpc-batch-anon-withheld.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const JSON_CT = { 'content-type': 'application/json' }
const REQ = JSON.stringify([
  { jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 'rec-7f3a' } },
  { jsonrpc: '2.0', id: 2, method: 'notice.list', params: {} },
])
const RECORD = { id: 'rec-7f3a', title: 'tenant-a settings' }
const NOTICES = [{ id: 'n-1', text: 'maintenance window' }]
const served = (id: number, result: unknown) => ({ jsonrpc: '2.0', id, result })
const refused = (id: number) => ({
  jsonrpc: '2.0',
  id,
  error: { code: -32001, message: 'Forbidden' },
})

const fact = (
  id: string,
  persona: string | null,
  reply: unknown[],
  seq: number,
  responseHeaders: Record<string, string> = JSON_CT,
): KisFact => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4410/',
  method: 'POST',
  path: '/rpc',
  status: 200,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? 'member' : null,
  isAnonymous: persona === null,
  requestHeaders: JSON_CT,
  requestBody: REQ,
  responseHeaders,
  responseBody: JSON.stringify(reply),
})

const PROBE = fact('prb', 'member_a', [served(1, RECORD), served(2, NOTICES)], 0)
const withheld = (reply: unknown[], headers?: Record<string, string>): boolean =>
  anonBatchWithholdsProbedCalls(fact('anon', null, reply, 1, headers), PROBE, [])

describe('anonymous JSON-RPC batch scope reads the kernel veto (one path)', () => {
  test('true positive: the target call typed-refused, an unrelated sibling served, scopes out', () => {
    assert.equal(withheld([refused(1), served(2, NOTICES)]), true)
  })

  test('pmr-e7fe66614c28: the object read served anonymously, only the parameterless sibling refused', () => {
    assert.equal(withheld([served(1, RECORD), refused(2)]), false)
  })

  test('pmr-c7ee012a2df2: a percent-encoded mention of the object in a served sibling keeps the veto', () => {
    assert.equal(withheld([refused(1), served(2, [{ id: 'n-1', ref: 'rec%2D7f3a' }])]), false)
  })

  test('pmr-c7ee012a2df2: an exchange-level link header naming the object keeps the veto', () => {
    const headers = { ...JSON_CT, location: '/records/rec-7f3a' }
    assert.equal(withheld([refused(1), served(2, NOTICES)], headers), false)
  })

  test('a host mint in an anonymous error keeps the veto', () => {
    const anon = fact(
      'anon',
      null,
      [{ ...refused(1), error: { code: -32001, message: 'mint-9q2z' } }, served(2, NOTICES)],
      1,
    )
    assert.equal(anonBatchWithholdsProbedCalls(anon, PROBE, ['mint-9q2z']), false)
  })
})

test('a numeric probe argument is no exact candidate target: the veto stays', () => {
  const req = JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 7 } }])
  const at = (id: string, persona: string | null, reply: unknown[], seq: number): KisFact => ({
    ...fact(id, persona, reply, seq),
    requestBody: req,
  })
  const probe = at('prb', 'member_a', [served(1, { id: 7 })], 0)
  assert.equal(anonBatchWithholdsProbedCalls(at('anon', null, [refused(1)], 1), probe, []), false)
})
