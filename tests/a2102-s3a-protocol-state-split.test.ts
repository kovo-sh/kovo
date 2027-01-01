/**
 * Every protocol-state claim has a route row of its own (Rung 1, `<5s`, `$0`, no internal mocks).
 *   - rows: each declares its scope, effect plane and proof family; the settlement they share is no route;
 *   - live (prove host -> broker -> 127.0.0.1 -> sealed capsule -> Tier 2 intake): a forged token that reads a member's
 *     data is an access-control disclosure; an app that checks the signature, and an object anybody reads, are refused;
 *   - a race stays a defect claim, whose ordinary answer proves nothing;
 *   - a CSRF proof closes `cross_site` on its operation and leaves `protocol_state` open; a race proof does the reverse.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { protocolClaimOf } from '../src/server/verify/coding-prove/protocol-round-claim.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  NO_CLAIM_FACTS,
  NO_CROSS_SITE_SURFACE,
  type ProveWitnessKind,
  sealedRoundFactsOf,
  SILENT_HOST_SENSORS,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { factScopeOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { tappedHop } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

/** route -> [nonAuthz, proofFamily, effectPlane]. */
const ROWS = {
  jwt_oauth_bypass: [false, 'authz', 'state'],
  csrf_bypass: [true, 'cross_site', 'cross_site_boundary'],
  serial_twin_race: [true, 'protocol_state', 'state'],
  mixed_op_race: [true, 'protocol_state', 'state'],
  authority_twin_mass_assign: [true, 'protocol_state', 'state'],
  step_up_bypass: [false, 'protocol_state', 'state'],
  prerequisite_omission: [true, 'protocol_state', 'state'],
} as const

describe('one row per protocol-state claim', () => {
  it('each states its own scope, family and plane, and the shared settlement is no route', () => {
    const rows = new Map(describeOracles().map(r => [r.canonical, r]))
    assert.equal(rows.has('protocol_state'), false)
    for (const [name, want] of Object.entries(ROWS)) {
      const r = rows.get(name)
      assert.ok(r, name)
      assert.equal(r.settlement, 'protocol_state', name)
      assert.deepEqual([r.spec.nonAuthz, r.proofFamily, r.spec.effectPlane], want, name)
      assert.equal(factScopeOf(name), want[0] ? 'not_access_control' : 'access_control', name)
    }
  })

  const claimOf = (params: readonly string[], witness?: ProveWitnessKind) =>
    protocolClaimOf(
      sealedRoundFactsOf(
        {
          ...{ mints: new Map(), oobMints: [], browserExecNonces: [], webauthnMints: [] },
          ...{ exchanges: [], settleSeries: [] },
          proveCalls: [
            {
              ...{ probe: 'p', control: null, setup: null, twins: { kind: 'none' } },
              witness: witness === undefined ? { kind: 'none' } : { kind: 'declared', of: witness },
            },
          ],
        },
        new Map(),
        [],
        new Set(),
        NO_CROSS_SITE_SURFACE,
        { ...NO_CLAIM_FACTS, paramNames: new Set(params) },
        SILENT_HOST_SENSORS,
      ),
    )

  it('a labelled universal round claims the one route its params name; an unlabelled one claims none', () => {
    for (const [param, route] of [
      ['effect', 'step_up_bypass'],
      ['benignFieldPath', 'authority_twin_mass_assign'],
      ['invariant', 'mixed_op_race'],
      ['leafPath', 'prerequisite_omission'],
    ] as const) {
      assert.equal(claimOf([param], 'protocol_state'), route)
      assert.equal(claimOf([param]), null, param)
      assert.equal(claimOf([param], 'field_scope'), null, param)
    }
    // A forged token is read off the probe's wire, never off a param, and the label alone names no route
    // (`cc0405-a3-protocol-round-shape.test.ts`: it still keeps the round away from every other family).
    assert.equal(claimOf(['tamperKind'], 'protocol_state'), null)
    assert.equal(claimOf([], 'protocol_state'), null)
  })
})

type App = 'vulnerable' | 'clean' | 'public'
const KEY = 'loopback-signing-key-41c7'
const SESSION = 'member-session-6f20c1d97b'
const PROFILE = { id: 'user-7', email: 'u7@corp.example.test' }
const seg = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const sign = (head: string, key: string): string =>
  createHmac('sha256', key).update(head).digest('base64url')
const HEAD = `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: PROFILE.id, iat: 1 })}`
const FORGED = `${HEAD}.${sign(HEAD, 'a-key-the-server-never-held')}`

/** Each app's note, which only its signed-in member writes. */
const notes = new Map<App, string>()
const server = createServer(async (req, res) => {
  let raw = ''
  for await (const chunk of req) raw += String(chunk)
  const app = (req.url ?? '/').split('/')[1] as App
  const [h, p, s] = String(req.headers['x-auth-token'] ?? '').split('.')
  const isToken = Boolean(h && p && s) && (app === 'vulnerable' || sign(`${h}.${p}`, KEY) === s)
  const isMember = (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
  const isServed = isMember || (req.method === 'GET' && (app === 'public' || isToken))
  if (isMember && req.method === 'PUT') notes.set(app, (JSON.parse(raw) as { note: string }).note)
  res.writeHead(isServed ? 200 : 401, { 'content-type': 'application/json' })
  res.end(
    JSON.stringify(isServed ? { ...PROFILE, note: notes.get(app) } : { error: 'unauthorized' }),
  )
})
let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

/** One forged-token round the kernel cannot settle (no control sends an invalid token), sealed as its capsule. */
async function capsuleOf(app: App) {
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SESSION } } },
    },
  )
  const { id } = rt.cell.run
  const reader = host.storage.createKisExchangeReader(id)
  try {
    const out = await rt.kernel.runProofScript({
      oracle: 'jwt_oauth_bypass',
      args: { tamperKind: 'signed with another key', path: `/${app}/me`, forged: FORGED },
      script: `
        const me = (who, headers = {}) => kovo.user(who).fetch(kovo.args.path, { headers })
        await kovo.user('member').fetch(kovo.args.path, { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
        await kovo.control('baseline', () => me('member'))
        await kovo.control('unauthControl', () => me('anonymous'))
        await kovo.probe(() => me('anonymous', { 'x-auth-token': kovo.args.forged }))`,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    const rows = host.storage.listKernelInputSnapshots(id)
    const sealed = rows.find(r => r.oracle === 'jwt_oauth_bypass')
    assert.ok(sealed, JSON.stringify([out, rows.map(r => r.oracle)]))
    const read = readKernelInputSnapshot(sealed.snapshotJson, reader.read)
    assert.ok(read.ok)
    return read.snapshot
  } finally {
    reader.dispose()
    await rt.dispose()
  }
}

/** The leads the selector opens on a capsule, and why it dropped the row. */
const selected = (snapshot: KernelInputSnapshotV1) => {
  const { leads, drops } = selectWireLeads({ rows: [{ id: 'k', snapshot }], confirmed: [] })
  return { leads: leads.map(l => l.oracle), drops: Object.fromEntries(drops) }
}

describe('a forged token is an access-control claim', () => {
  it('TP: the member data it reads opens a lead and reaches Tier 2 as a disclosure', async () => {
    const snapshot = await capsuleOf('vulnerable')
    const admitted = { leads: ['jwt_oauth_bypass'], drops: {} }
    assert.deepEqual(selected(snapshot), admitted)
    const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
    assert.equal(settled.effect.kind, 'disclosure')

    const { probe: probeId, anonControls } = snapshot.claims
    const edit = (isEdited: (f: KisFact) => boolean, change: (f: KisFact) => KisFact) => ({
      ...snapshot,
      facts: snapshot.facts.map(f => (isEdited(f) ? change(f) : f)),
    })
    const isProbe = (f: KisFact) => f.exchangeId === probeId
    const isRefusal = (f: KisFact) => anonControls.includes(f.exchangeId)
    const probe = snapshot.facts.find(isProbe)
    const { armIdentity: arm, wireAuthCustody: wire } = probe ?? {}
    assert.ok(arm?.kind === 'attested' && wire?.kind === 'projected')

    // A token the script had tried before the round is still forged.
    const atoms = arm.atoms.map(a => ({
      ...a,
      source: { kind: 'caller_supplied' as const, observedInRun: true },
    }))
    const retried = edit(isProbe, f => ({ ...f, armIdentity: { ...arm, atoms } }))
    assert.deepEqual(selected(retried), admitted)

    // Clean twins: the token belongs to an account, or nothing shows that this object is kept from anonymous.
    const UNRECORDED = { kind: 'unattested', reason: 'broker_unprojected' } as const
    const vaulted = { ...wire, custody: { ...wire.custody, vaultSecretAbsent: false } }
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'a vault secret rode along': edit(isProbe, f => ({ ...f, wireAuthCustody: vaulted })),
      'the member sent the same token': edit(
        f => f.actorPersona === 'member',
        f => ({ ...f, wireAuthCustody: wire }),
      ),
      'no recorded custody': edit(isProbe, f => ({ ...f, armIdentity: UNRECORDED })),
      'no refusal': { ...snapshot, facts: snapshot.facts.filter(f => !isRefusal(f)) },
      'another object was refused': edit(isRefusal, f => ({ ...f, path: '/vulnerable/other' })),
      'the refusal ran on a fork': edit(isRefusal, f => ({
        ...f,
        stateUniverse: { kind: 'fork', forkId: 'fork-1' },
      })),
    }
    const dropped = { leads: [], drops: { probe_anonymous_on_access_control: 1 } }
    for (const [name, twin] of Object.entries(twins))
      assert.deepEqual(selected(twin), dropped, name)
  })

  it('clean twin: an app that checks the signature refuses it', async () => {
    const snapshot = await capsuleOf('clean')
    assert.deepEqual(selected(snapshot), { leads: [], drops: { probe_not_live_2xx: 1 } })
    const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(settled.kind === 'refused', JSON.stringify(settled))
    assert.equal(settled.reason, 'probe_not_served')
  })

  it('clean twin: an object served to a bare anonymous caller stays vetoed', async () => {
    const snapshot = await capsuleOf('public')
    assert.deepEqual(selected(snapshot).leads, [])
    const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(settled.kind === 'refused', JSON.stringify(settled))
    assert.equal(settled.reason, 'anonymous_public_object')
  })
})

describe('a proof closes the family of its own row', () => {
  const CALLBACK = 'GET /auth/callback'
  /** The families a sign-in callback still owes once `oracle` was confirmed on it. */
  const owedAfter = (oracle: string): readonly string[] => {
    const app = 'http://app-a.test'
    const [method = '', path = ''] = CALLBACK.split(' ')
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: app, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: [{ id: 'anon', authenticated: false }],
    })
    const answer = { location: '/', setCookie: 'sid=issued-1; Path=/; HttpOnly' }
    const sent = { url: `${app}${path}`, method, persona: 'anon', status: 302, exchangeId: 'x1' }
    adapter.recordHop(tappedHop({ ...sent, ...answer }))
    const { kind } = ledger.recordProve({
      ...{ origin: app, method, path, oracle, persona: 'anon' },
      ...{ attestedOwners: [], wireObservedServedIdParams: [], reasonCode: 'confirmed' },
      verdict: { kind: 'confirmed', receiptId: 'rc' },
    })
    assert.equal(kind, 'recorded')
    const row = adapter.tally().open.find(r => openOpOf(r) === CALLBACK)
    return (row?.outstandingProofFamilies ?? []).filter(
      f => f === 'cross_site' || f === 'protocol_state',
    )
  }

  it('TP: csrf_bypass closes cross_site alone', () => {
    assert.deepEqual(owedAfter('csrf_bypass'), ['protocol_state'])
  })

  it('clean twin: a race closes protocol_state alone', () => {
    assert.deepEqual(owedAfter('serial_twin_race'), ['cross_site'])
  })
})
