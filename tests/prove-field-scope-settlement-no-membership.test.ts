/**
 * Rung-1 (<5s, $0) pin for post-merge P0 pmr-2e0040115a7a: a `witness: { kind: 'membership' }` param never selects
 * the membership witness (only the registry `mode: 'membership'` row does, over host `membershipDecoy` mints
 * lineages), and no mask-path host hint advertises it; the default-mode round settles on the mask path.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const core = {
  runId: 'run-field-scope-no-membership',
  evidence: { kind: 'unbound', reason: 'fact_log_unbound' },
  personaMap: new Map([
    ['alice', { id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
  ]),
  attestedCredentials: new Map(),
  kernel: {},
} as unknown as ProveHostCore

const ex = (seq: number, roleTag: string): RecordedProveExchange =>
  ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/users',
    pathAndQuery: '/api/users',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/users`,
    rawRequestHeaders: {},
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    responseJson: [],
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
    roleTag,
  }) as unknown as RecordedProveExchange

const roundState = (cliArgs: Record<string, unknown>): RoundState =>
  ({
    ...newRoundExecLedgers(),
    round: 1,
    explore: false,
    mints: new Map(),
    canaries: [],
    exchanges: [ex(1, 'baseline')],
    deferred: [],
    oobMints: [],
    seq: 100,
    notes: new Map(),
    bindings: newProveRoundBindings(cliArgs),
  }) as unknown as RoundState

test('field_scope_rls: a membership witness param never routes to a hollow membership settlement', async () => {
  const args = { witness: { kind: 'membership', objectIds: ['o1', 'o2'] } }
  const out = await settlePrepared(core, roundState(args), {
    oracle: 'field_scope_rls',
    script: '',
  })
  assert.equal(out.reasonCode, 'missing_witness_role')
  assert.match(
    String(out.hint),
    /baseline arm .*kovo\.control\(\(\) => owner\.fetch\(docUrl\)\); await kovo\.probe\(\(\) => /s,
  )
  assert.doesNotMatch(String(out.hint), /role:'(baseline|probe)'/)
  assert.doesNotMatch(JSON.stringify(out), /membership/)
})

test('field_scope_rls: a malformed witness param is not advertised as a membership hint', async () => {
  const out = await settlePrepared(core, roundState({ witness: 'x' }), {
    oracle: 'field_scope_rls',
    script: '',
  })
  assert.doesNotMatch(JSON.stringify(out), /membership/)
})
