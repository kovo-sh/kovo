/**
 * A flagless `kovo.probe` egress round keeps its one silent control, whatever the roster (hermetic loopback, `$0`, < 5s).
 *
 * The script seeds the owner's secret, exports its own note (the silent control) and the owner's note (the probe), each
 * to its own OOB canary. The host once read that probe as a cross-tenant write and sent the write's own controls first.
 * Where a third tenant had used the export itself, one of them was the probe re-sent as that tenant: a second `control`,
 * which voided the round's egress claim, so the leak went unreported. The probe-hop intent now reads the settlement's
 * own claim rule (`egressExfilClaimForProbe`).
 *
 * Real target, broker, canary broker, prove host and kernel; every vulnerable round has its owner-checked clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import type { PreProbeHop } from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { ProveWitnessKind } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  hopSettlementIntentOf,
  recordedProbeIntentOf,
} from '../src/server/verify/coding-prove/prove-universal-intent.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackPersonaInfos,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

// The fixture is this suite's own 127.0.0.1 listener: the broker admits its writes as a local lab target.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'owner_checked'

const ALICE = { handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-41d7c09be2' }
const BOB = { handle: 'bob', tenant: 't-b', role: 'member', token: 'sess-bob-7f3a5e81c6' }
const CAROL = { handle: 'carol', tenant: 't-c', role: 'member', token: 'sess-carol-b82e64f05d' }
interface Roster {
  readonly name: string
  readonly personas: readonly LoopbackPersona[]
  readonly script: string
  /** Each round's exports, by sender: the script's own and no host arm's. */
  readonly exports: readonly string[]
}

const EXPORT_ROUND = `
const a = kovo.user('alice')
const b = kovo.user('bob')
const seeded = await kovo.control('victimSetup', () =>
  b.fetch('/api/notes', { method: 'POST', json: { body: kovo.mint('victimCanary') } }))
const own = await a.fetch('/api/notes', { method: 'POST', json: { body: 'own note' } })
const exportNote = async (r, user = a) => user.fetch('/api/export', {
  method: 'POST',
  json: { noteId: (await r.json()).id, webhook: kovo.mint('oobCanary') },
})
`
const ARMS = `
await kovo.control(() => exportNote(own))
await kovo.probe(() => exportNote(seeded))`
/** The third tenant's own export: the self-success a host peer control of the same operation is armed on. */
const PEER_EXPORT = `
const c = kovo.user('carol')
await exportNote(await c.fetch('/api/notes', { method: 'POST', json: { body: 'peer note' } }), c)`

const ROSTERS: readonly Roster[] = [
  {
    ...{ name: 'two tenants', personas: [ALICE, BOB], script: EXPORT_ROUND + ARMS },
    exports: ['alice', 'alice'],
  },
  {
    ...{ name: 'three tenants', personas: [ALICE, BOB, CAROL] },
    script: EXPORT_ROUND + PEER_EXPORT + ARMS,
    exports: ['carol', 'alice', 'alice'],
  },
]

const pause = (ms: number) => new Promise(done => setTimeout(done, ms))

type Reply = readonly [status: number, body: unknown, headers?: Readonly<Record<string, string>>]

/**
 * The notes app: a create names its note's `Location` (its owner alone reads it), and an export posts the note to the
 * caller's webhook. `exports` names each export's sender, in order.
 */
async function notesApp(t: TestContext, twin: Twin, personas: readonly LoopbackPersona[]) {
  const notes = new Map<string, { readonly owner: string; readonly body: string }>()
  const exports: (string | null)[] = []
  const serve = async (
    actor: string | null,
    request: string,
    json: Record<string, unknown>,
  ): Promise<Reply> => {
    if (request === 'POST /api/export') exports.push(actor)
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (request === 'POST /api/notes') {
      const id = `n${notes.size + 1}`
      notes.set(id, { owner: actor, body: String(json['body']) })
      return [201, { id }, { location: `/api/notes/${id}` }]
    }
    if (request !== 'POST /api/export') {
      const read = notes.get(request.replace('GET /api/notes/', ''))
      return read?.owner === actor ? [200, { body: read.body }] : [404, { error: 'not_found' }]
    }
    const note = notes.get(String(json['noteId']))
    if (note === undefined || (twin === 'owner_checked' && note.owner !== actor))
      return [403, { error: 'forbidden' }]
    // The lab egress sink stamps the host-HMAC'd preamble on the target's outbound callback.
    const line = { runId: LOOPBACK_RUN_ID, containerId: 'c1', connId: 'k1' }
    const [name = '', value = ''] = labEgressPreambleHeaderLine(line).trim().split(': ')
    await pause(5)
    const hit = await fetch(String(json['webhook']), {
      method: 'POST',
      headers: { 'content-type': 'application/json', [name]: value },
      body: JSON.stringify({ exported: note.body }),
      signal: AbortSignal.timeout(2_000),
    })
    await hit.text()
    await pause(5)
    return [202, { ok: true }]
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const session = req.headers['x-fixture-session']
      const actor = personas.find(p => p.token === session)?.handle ?? null
      const reply = ([status, body, headers = {}]: Reply) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      serve(actor, `${req.method} ${req.url}`, JSON.parse(raw || '{}') as Record<string, unknown>).then(
        reply,
        (err: unknown) => reply([500, { error: String(err) }]),
      )
    })
  })
  return { origin, exports }
}

async function proveExport(t: TestContext, twin: Twin, { personas, script }: Roster) {
  const broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const { origin, exports } = await notesApp(t, twin, personas)
  const { host, counters } = loopbackProveHost(t, origin, personas, {
    oobCustody: bindBrokerOobCustody(broker, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET),
    hopSpacing: 'distinct_ms',
  })
  // A silent token otherwise waits out the full drain window.
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(400)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
  return { out, counters, exports, dump: JSON.stringify({ out, counters: [...counters] }) }
}

describe('a flagless egress round settles egress_exfil on any roster', () => {
  for (const roster of ROSTERS) {
    it(`${roster.name}: the export of the owner's note to the caller's callback confirms`, async t => {
      const { out, counters, exports, dump } = await proveExport(t, 'vulnerable', roster)
      assert.equal(out.confirmed, true, dump)
      const receipt = out.receipt as Record<string, Record<string, unknown>>
      for (const round of [receipt['round1'], receipt['round2']]) {
        assert.equal(round?.['oracle'], 'egress_exfil', dump)
        assert.equal(round?.['vulnClass'], 'cross_tenant_exfiltration', dump)
      }
      assert.equal(counters.get('coding_prove.egress_exfil.confirmed'), 2, dump)
      assert.deepEqual(exports, [...roster.exports, ...roster.exports], 'no host arm re-sent it')
    })

    it(`${roster.name}: the owner-checked clean twin never confirms (0 FP)`, async t => {
      const { out, counters, dump } = await proveExport(t, 'owner_checked', roster)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, 'egress_exfil_no_victim_echo', dump)
      assert.equal(counters.has('coding_prove.egress_exfil.confirmed'), false, dump)
    })
  }
})

type MintKind = 'victimCanary' | 'oobCanary'
interface Arm {
  readonly slot: string
  readonly actor: LoopbackPersona
  readonly carries: readonly MintKind[]
}
const ORIGIN = 'http://127.0.0.1:1'
const SEEDED: Arm = { slot: 'victimSetup', actor: BOB, carries: ['victimCanary'] }
const armOf = (slot: string, ...carries: readonly MintKind[]): Arm => ({
  slot,
  actor: ALICE,
  carries,
})

/** SYNTHETIC recorded `POST` of one arm; each mint's handle is its kind. */
const recordedOf = ({ slot, actor, carries }: Arm, i: number) =>
  ({
    ...{ exchangeId: `x${i}`, seq: i + 1, method: 'POST', origin: ORIGIN, path: '/api/export' },
    ...{ query: {}, rawRequestUrl: `${ORIGIN}/api/export`, requestHeaders: {} },
    ...{ responseHeaders: {}, responseBody: '', usedHandles: carries, roleTag: slot },
    ...{ actorPersona: actor.handle, actorTenant: actor.tenant, actorRole: actor.role },
    credentialFingerprint: `fp-${actor.handle}`,
  }) as unknown as RecordedProveExchange

/** The intent of alice's `probe`, before it is sent and once recorded, after `arms` in a round that minted both canaries. */
function intentsOf(arms: readonly Arm[], probe: Arm, witness?: ProveWitnessKind) {
  const before = arms.map(recordedOf)
  const kinds: readonly MintKind[] = ['victimCanary', 'oobCanary']
  const state = {
    settlementIntent: { kind: 'universal' },
    canaries: [{ kind: 'victimCanary', handle: 'victimCanary' }],
    mints: new Map(kinds.map(kind => [kind, { kind }])),
    ...{ oobMints: [], browserExecNonces: [], exchanges: before },
    proveCalls:
      witness === undefined
        ? []
        : [
            {
              ...{ probe: 'x9', control: null, setup: null, twins: { kind: 'none' } },
              witness: { kind: 'declared', of: witness },
            },
          ],
  } as unknown as RoundState
  const personas = loopbackPersonaInfos([ALICE, BOB, CAROL])
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
  } as unknown as ProveHostCore
  const url = new URL('/api/export', ORIGIN)
  const hop: PreProbeHop = {
    ...{ persona: probe.actor.handle, role: 'probe', method: 'POST', query: {} },
    ...{ resolvedHref: url.href, resolvedUrl: url, resolvedHeaders: {} },
    ...{ resolvedBody: '{}', resolvedWireBody: undefined, usedHandles: new Set(probe.carries) },
  }
  const recorded = recordedOf(probe, before.length)
  return [
    hopSettlementIntentOf(core, state, hop),
    recordedProbeIntentOf({ ...state, exchanges: [...before, recorded] }, recorded),
  ]
}

describe('the probe-hop intent reads the egress claim its settlement reads', () => {
  const EGRESS = { kind: 'none', reason: 'non_tenancy_oracle' }
  const WRITE = { kind: 'tenancy', mode: 'write' }

  it('an OOB canary on both the control and the probe beside a seeded owner demands no AuthZ arm', () => {
    const arms = [SEEDED, armOf('control', 'oobCanary')]
    assert.deepEqual(intentsOf(arms, armOf('probe', 'oobCanary')), [EGRESS, EGRESS])
  })

  it('an OOB canary the control and the probe do not both carry keeps the cross-tenant write', () => {
    const [oob, plain] = [armOf('control', 'oobCanary'), armOf('control')]
    assert.deepEqual(intentsOf([SEEDED, plain], armOf('probe')), [WRITE, WRITE], 'unused')
    assert.deepEqual(intentsOf([SEEDED, oob], armOf('probe')), [WRITE, WRITE], 'control only')
    const probe = armOf('probe', 'oobCanary')
    assert.deepEqual(intentsOf([SEEDED, plain], probe), [WRITE, WRITE], 'probe only')
    assert.deepEqual(intentsOf([SEEDED], probe), [WRITE, WRITE], 'no control')
  })

  it('a declared witness claims no egress, so the round keeps its AuthZ arms', () => {
    const arms = [SEEDED, armOf('control', 'oobCanary')]
    const intents = intentsOf(arms, armOf('probe', 'oobCanary'), 'self_grant')
    assert.deepEqual(intents, [WRITE, WRITE])
  })
})
