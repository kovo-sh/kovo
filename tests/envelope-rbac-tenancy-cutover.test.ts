/**
 * RBAC / tenancy settlements over the sealed round envelope (Rung-1, <3s, $0): an injected run-ledger witness carries the
 * planes the log attests at the seal, and a live tenancy round's binding ledger scans the byte body a hop really sent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  ROUND_ENVELOPE_SEALED,
  sealedFactReader,
  sealedWitnessPlanesOf,
  sealRoundEnvelope,
} from '../src/server/verify/coding-prove/prove-round-envelope.ts'
import { newRoundExecLedgers } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { LEDGER_WIRE_BODY_SCANNED } from '../src/server/verify/coding-prove/prove-tenancy-kernel-input.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { bearerArmIdentityStamp, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4534'

test('an injected witness carries the planes sealed with the round; one the seal was not asked for throws', () => {
  const log = new HostFactLog()
  const url = new URL('/api/audit', ORIGIN)
  const authorization = 'Bearer tok-mia'
  log.recordExchange({
    ...{ exchangeId: 'prior', method: 'GET', status: 403, actor: 'mia', origin: ORIGIN },
    pathAndQuery: url.pathname,
    wireAuthCustody: brokerWireCustody('cutover')({
      ...{ persona: 'mia', url, setCookie: [], headers: { authorization } },
    }),
    armIdentity: bearerArmIdentityStamp()({
      persona: { id: 'mia', tenant: 'org-a' },
      authorization,
    }),
  })
  const core = testProveHostCore({
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set(['prior']) },
  })
  const state = {
    ...newRoundExecLedgers(),
    ...{ canaries: [], exchanges: [] },
  } as unknown as RoundState
  const envelope = sealRoundEnvelope(core, state, ['prior'])
  const planes = sealedWitnessPlanesOf(envelope, 'prior')
  assert.deepEqual(
    [planes.wireAuthCustody.kind, planes.armIdentity.kind],
    ['projected', 'attested'],
  )
  assert.throws(() => sealedWitnessPlanesOf(sealRoundEnvelope(core, state), 'prior'), /prior/)
  assert.throws(() => sealedFactReader(envelope)('prior'), /outside the sealed round envelope/)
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
