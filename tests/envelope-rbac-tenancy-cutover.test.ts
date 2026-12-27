/**
 * RBAC / tenancy settlements over the sealed round envelope (Rung-1, <3s, $0): a hop the envelope never sealed is never
 * read, an unquiesced origin settles the RBAC round before anything else, and a live tenancy round's binding ledger scans
 * the byte body a hop really sent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  ROUND_ENVELOPE_SEALED,
  sealedFactReader,
  sealRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { LEDGER_WIRE_BODY_SCANNED } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import {
  boundRoleWitnessTestPort,
  NO_SMALL_DOMAIN_K6,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { UNSTAMPED_HOPS } from './helpers/stub-round-envelope.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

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

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 't-a', role: 'member', token: 'tok-owner' },
  { handle: 'outsider', tenant: 't-b', role: 'member', token: 'tok-outsider' },
]

/** Notes in folders: the owner's note create is a byte body under a folder the same round created. */
async function proveFolderNoteRead(t: TestContext, twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { id: string; owner: string; body: unknown }>()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST' && url.pathname === '/api/folders') return [201, { id: randomUUID() }]
    if (method === 'POST') {
      const note = { id: randomUUID(), owner: actor, body: json.body }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = notes.get(url.pathname.slice('/api/notes/'.length))
    if (!note || (twin === 'clean' && note.owner !== actor)) return [404, { error: 'not_found' }]
    return [200, note]
  })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const v = kovo.mint('victimCanary');
      const folder = await (await kovo.http('owner', {
        method: 'POST', url: '/api/folders', json: { name: 'f' },
      })).json();
      const created = await kovo.http('owner', {
        method: 'POST', url: '/api/folders/' + folder.id + '/notes',
        headers: { 'content-type': 'application/json' },
        body: new TextEncoder().encode(JSON.stringify({ body: v })),
      }); kovo.bind({ victimSetup: created });
      const { id } = await created.json();
      await kovo.diff({ probe: () => kovo.http('outsider', { method: 'GET', url: '/api/notes/' + id }) });
    `,
  })
  return { out, counters }
}

describe('live tenancy round with a byte-body owner create', () => {
  test('vulnerable: confirmed, sealed once per input, the ledger scans the byte body', async t => {
    const { out, counters } = await proveFolderNoteRead(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((counters.get(ROUND_ENVELOPE_SEALED) ?? 0) > 0)
    assert.ok((counters.get(LEDGER_WIRE_BODY_SCANNED) ?? 0) > 0, JSON.stringify([...counters]))
  })

  test('clean twin: rejected (0 FP) over the same scanned round', async t => {
    const { out, counters } = await proveFolderNoteRead(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok((counters.get(LEDGER_WIRE_BODY_SCANNED) ?? 0) > 0)
  })
})
