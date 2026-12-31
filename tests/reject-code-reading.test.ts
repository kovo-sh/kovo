/**
 * An unregistered reject code is named, never blended into a registered inadmissible class: the reader returns its raw
 * token, and the lead selector drops the row as `reject_code_unregistered` with that token counted. It stays a hard drop
 * that vetoes nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import {
  classifyKernelRejectCode,
  readRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const MISSPELLED = 'setup_rejected_non2x'

function row(id: string, reasonCode: string, path: string): SealedKisRow {
  const fact = (exchangeId: string, seq: number, persona: string | null, status: number) => ({
    ...{ exchangeId, seq, origin: 'http://127.0.0.1:4484', method: 'GET', path, status },
    ...{ actor: persona, actorPersona: persona, requestHeaders: {}, responseHeaders: {} },
    ...{ requestBody: null, responseBody: '{"id":"1"}', responseJson: { id: '1' } },
  })
  const snapshot = {
    ...{
      schemaVersion: 1,
      oracle: 'serial_twin_race',
      opId: null,
      outcome: 'rejected',
      reasonCode,
    },
    ...{ failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [fact(`${id}-prb`, 1, 'member_a', 200), fact(`${id}-anon`, 2, null, 401)],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: '',
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

test('the reader separates a registered inconclusive code from an unregistered token', () => {
  assert.deepEqual(readRejectCode(' Settlement_Phase_Ended '), {
    kind: 'registered',
    code: 'settlement_phase_ended',
    cls: 'inconclusive',
  })
  assert.deepEqual(readRejectCode(MISSPELLED), { kind: 'unregistered', token: MISSPELLED })
  assert.deepEqual(readRejectCode(''), { kind: 'unregistered', token: '' })
  assert.equal(classifyKernelRejectCode(MISSPELLED), 'inconclusive')
  for (const code of ['preflight_x', 'guard_anchor_x', 'same_tenant', 'sandbox_api_misuse'])
    assert.equal(readRejectCode(code).kind, 'registered', code)
})

test('the selector drops an unregistered code under its own reason and names the token', () => {
  const { leads, drops, unregisteredRejectCodes, wireVetoes } = selectWireLeads({
    rows: [
      row('a', MISSPELLED, '/api/a'),
      row('b', MISSPELLED, '/api/b'),
      row('c', 'setup_rejected_non2xx', '/api/c'),
    ],
    confirmed: [],
  })
  assert.deepEqual([leads, wireVetoes], [[], []])
  assert.deepEqual(Object.fromEntries(drops), {
    reject_code_unregistered: 2,
    reject_class_not_admissible: 1,
  })
  assert.deepEqual([...unregisteredRejectCodes], [[MISSPELLED, 2]])
})

test('a registered code selects as before: an admissible one leads beside an unregistered sibling', () => {
  const { leads, unregisteredRejectCodes } = selectWireLeads({
    rows: [row('a', MISSPELLED, '/api/a'), row('b', 'causal_write_unarmed', '/api/a')],
    confirmed: [],
  })
  assert.deepEqual(
    leads.map(l => l.reasonCode),
    ['causal_write_unarmed'],
  )
  assert.equal(unregisteredRejectCodes.size, 1)
})
