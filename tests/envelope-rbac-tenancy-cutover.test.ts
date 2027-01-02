/**
 * RBAC / tenancy settlements over the sealed round envelope (Rung-1, <3s, $0): a hop the envelope never sealed is never
 * read, an unquiesced origin settles the RBAC round before anything else, and a live tenancy round's binding ledger scans
 * the byte body a hop really sent.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  sealedFactReader,
  sealRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  boundRoleWitnessTestPort,
  NO_SMALL_DOMAIN_K6,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { UNSTAMPED_HOPS } from './helpers/stub-round-envelope.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4534'

test('a hop outside the sealed round is refused, never read without its custody', () => {
  const state = {
    ...newRoundExecLedgers(),
    ...{ canaries: [], exchanges: [] },
  } as unknown as RoundState
  const core = testProveHostCore({ evidence: { kind: 'unbound', reason: 'test' } })
  const read = sealedFactReader(sealRoundEnvelope(core, state))
  assert.throws(() => read('prior'), /outside the sealed round envelope/)
})

test('an origin a sibling mutated over the proof window settles the RBAC round as unquiesced', async () => {
  const hop = (id: string, seq: number, actor: string, status: number, roleTag?: string) =>
    ({
      ...{ exchangeId: id, seq, origin: ORIGIN, method: 'GET', status, query: {} },
      ...{ path: '/api/audit', pathAndQuery: '/api/audit', requestHeaders: {} },
      ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":"a1"}' },
      ...{ responseJson: { id: 'a1' }, usedHandles: [], actorPersona: actor },
      actorTenant: actor === 'anonymous' ? null : 'org-a',
      actorRole: actor === 'anonymous' ? null : actor === 'ada' ? 'admin' : 'member',
      credentialFingerprint: actor === 'anonymous' ? null : `fp-${actor}`,
      ...(roleTag ? { roleTag } : {}),
    }) as unknown as RecordedProveExchange
  const exchanges = [
    hop('ctl', 1, 'ada', 200, 'privilegedControl'),
    hop('anon', 2, 'anonymous', 401),
    hop('prb', 3, 'mia', 200, 'probe'),
  ]
  const infoOf = (id: string) => ({
    ...{ id, tenant: id === 'anonymous' ? null : 'org-a' },
    role: id === 'ada' ? 'admin' : 'member',
  })
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: [infoOf('ada'), infoOf('mia')],
      personaInfoOf: infoOf,
      roleWitnesses: boundRoleWitnessTestPort(() => []),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: () => undefined,
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      originQuiesce: () => ({
        kind: 'run_window',
        proof: {
          ...{ kind: 'broker_origin_quiesced', epochStart: 3, epochEnd: 5 },
          ...{ ownMutatingExchanges: 0, foreignMutationsInWindow: 1, uncertainEpoch: false },
        },
      }),
      ...UNSTAMPED_HOPS,
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )
  assert.equal(out.confirmed, false)
  assert.match(out.hint ?? '', /origin not quiesced/)
})
