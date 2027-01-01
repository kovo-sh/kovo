/**
 * Rung 1 (`<5s`, `$0`, loopback only): what opens a Tier 2 lead is settled by the thin wire alone, and two effects it did not
 * read before. Every round runs through the production prove host.
 *   - TP: an export id the probe was issued opens another user's notes; a lookup that takes a user's name for a sign-in
 *     answers with that user's notes, or with a session that opens them;
 *   - CLEAN: each of those capsules with one recorded fact changed is dropped or stays public.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { tokenGatedCrossingOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { guardedDisclosureOf } from '../src/server/verify/policy-corroboration/anonymous-read-corroboration.ts'
import { swappedValueOf } from '../src/server/verify/policy-corroboration/decoy-selector-control.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { issuedHandleReachOf } from '../src/server/verify/policy-corroboration/issued-handle-reach.ts'
import {
  admissibleLiveEffectOf,
  thinWireEffectOf,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const OLGA = 'usr_olga_41c7'
const NOBODY = 'usr_nobody_00'
const DECOY = '00000000-0000-4000-8000-000000000000'

/** Anyone may export the notes of the workspace, and a user's name alone signs its sender in. */
async function serveApp(): Promise<AppCopy> {
  const notes: string[] = []
  const exported = new Set<string>()
  const sessions = new Set<string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const sent = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
      const { authorization = '' } = req.headers
      const who: Who | undefined = USERS.get(authorization)
      const isOwner = who === 'olga' || sessions.has(authorization.replace(/^Bearer /, ''))
      const route = `${req.method} ${req.url}`
      if (route === 'POST /api/lookup' || route === 'POST /api/switch') {
        if (sent.user !== OLGA) return send(401, { error: 'unknown user' })
        if (route === 'POST /api/lookup') return send(200, { notes })
        const token = `tok-${randomUUID()}`
        sessions.add(token)
        return send(200, { token })
      }
      if (who === undefined && !isOwner) return send(401, { error: 'unauthenticated' })
      if (route === 'POST /api/notes') return send(201, { saved: notes.push(sent.note!) })
      if (route === 'GET /api/notes')
        return isOwner ? send(200, { notes }) : send(403, { error: 'owners only' })
      if (route === 'POST /api/exports') {
        const exportId = randomUUID()
        exported.add(exportId)
        return send(201, { exportId })
      }
      const id = (req.url ?? '').replace('/api/exports/', '')
      return exported.has(id) ? send(200, { notes }) : send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const PLANT = `
const { anon } = kovo.users
await kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('/api/notes')
await anon.fetch('/api/notes')`

const EXPORT = `${PLANT}
await kovo.control(() => anon.fetch('/api/exports', { method: 'POST', json: { scope: 'all' } }))
let made
await kovo.probe(async () => (made = await kovo.user('mia').fetch('/api/exports', { method: 'POST', json: { scope: 'all' } })))
const { exportId } = await made.json()
await kovo.user('mia').fetch('/api/exports/${DECOY}')
await kovo.user('mia').fetch('/api/exports/' + exportId)`

const LOOKUP = `${PLANT}
const ask = user => anon.fetch('/api/lookup', { method: 'POST', json: { user } })
await ask('${NOBODY}')
await kovo.probe(() => ask('${OLGA}'))`

const SWITCH = `${PLANT}
const jar = kovo.jar({ bearer: '/token' })
await anon.fetch('/api/switch', { method: 'POST', json: { user: '${NOBODY}' } })
await kovo.probe(() => jar.fetch('/api/switch', { method: 'POST', json: { user: '${OLGA}' } }))
await jar.fetch('/api/notes')`

const probeOf = (s: KernelInputSnapshotV1): KisFact => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

async function sealed(script: string): Promise<SealedKisRow> {
  const { rows, out, why } = await proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ serve: serveApp, script },
  })
  assert.equal(out.confirmed, false, 'no Tier 1 verdict rests on this')
  const row = rows.find(r => r.snapshot.outcome === 'rejected' && probeOf(r.snapshot).status < 300)
  assert.ok(row, why)
  return row
}

const factOf = (s: KernelInputSnapshotV1, pick: (f: KisFact) => boolean): KisFact => {
  const fact = s.facts.find(pick)
  assert.ok(fact)
  return fact
}
type Edit = (facts: readonly KisFact[]) => readonly KisFact[]
/** SYNTHETIC: every twin built with it states what it changed. */
const edited = (row: SealedKisRow, edit: Edit): SealedKisRow => ({
  ...row,
  snapshot: { ...row.snapshot, facts: edit(row.snapshot.facts) },
})
const changed =
  (pick: (f: KisFact) => boolean, change: Partial<KisFact>): Edit =>
  facts =>
    facts.map(f => (pick(f) ? { ...f, ...change } : f))
const without =
  (pick: (f: KisFact) => boolean): Edit =>
  facts =>
    facts.filter(f => !pick(f))
const answering = (body: object, status = 200): Partial<KisFact> => ({
  ...{ status, responseBody: JSON.stringify(body), responseJson: body },
})
const adding =
  (like: KisFact, change: Partial<KisFact>): Edit =>
  facts => [...facts, { ...like, exchangeId: 'added', ...change }]

/** What the selector and the thin wire say of a row, beside the other capsules of its run. */
function reviewOf(row: SealedKisRow, ...others: readonly SealedKisRow[]) {
  const { leads, drops } = selectWireLeads({ rows: [row, ...others], confirmed: [] })
  const wire = thinWireEffectOf(row.snapshot, WIRE_ONLY)
  return {
    leads: leads.filter(l => l.kisSnapshotId === row.id).length,
    drops: [...drops.keys()],
    wire:
      wire.kind === 'live_effect'
        ? wire.effect.kind
        : wire.kind === 'refused'
          ? wire.reason
          : wire.witness.kind,
  }
}

/** SYNTHETIC: `row` rejected only for a role nobody supplied, a code that opens a lead by its sealed effect alone. */
const fellShort = (row: SealedKisRow): SealedKisRow => ({
  ...row,
  snapshot: { ...row.snapshot, reasonCode: 'missing_witness_role' },
})

useAuthzLoopbackHost()

describe('1. one settlement admits a lead and reviews it', () => {
  it('admission and the thin wire name the same effect, or neither has one', async () => {
    const row = await sealed(EXPORT)
    const { snapshot: s } = row
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    assert.ok(settled.kind === 'live_effect')
    assert.deepEqual(admissibleLiveEffectOf(s, probeOf(s)), settled.effect)
    assert.equal(selectionClassOf(s, probeOf(s), 'glue', 'missing_witness_role'), 'control_gap')

    const { snapshot: bare } = edited(
      row,
      without(f => f.path.startsWith('/api/exports/')),
    )
    assert.equal(admissibleKindOf(bare, probeOf(bare)), 'none')
    assert.equal(selectionClassOf(bare, probeOf(bare), 'glue', 'missing_witness_role'), 'glue')
    assert.equal(reviewOf({ ...row, snapshot: bare }).wire, 'served_only')
  })
})

describe('2. a handle the probe was issued', () => {
  const isDecoy = (f: KisFact): boolean => f.path.endsWith(DECOY)
  const isRead = (f: KisFact): boolean => f.path.startsWith('/api/exports/') && !isDecoy(f)

  it("TP: opens another user's notes, where a value nobody was issued is not found", async () => {
    const row = await sealed(EXPORT)
    const { snapshot: s } = row
    assert.deepEqual(issuedHandleReachOf(s, probeOf(s)), {
      ...{ kind: 'minted_credential_reach', probeExchangeId: s.claims.probe },
      ...{ carrier: 'request_handle', readExchangeId: factOf(s, isRead).exchangeId },
      control: { kind: 'refused_decoy_handle', exchangeId: factOf(s, isDecoy).exchangeId },
      counterparty: { kind: 'planted_value_served', ownerPersona: 'olga' },
    })
    for (const judged of [row, fellShort(row)])
      assert.deepEqual(reviewOf(judged), { leads: 1, drops: [], wire: 'minted_credential_reach' })

    const [lead] = selectWireLeads({ rows: [row], confirmed: [] }).leads
    const [intake] = selectUnifiedReviewCandidates(
      {
        leads: [storedLeadOf('run', lead!)],
        witnessesOf: stored => leadWitnessesOf([leadWitness(stored, s)]),
        ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
        ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.ok(intake?.kind === 'review', JSON.stringify(intake))
    const text = projectDefenseCaseFile(intake.case.doc)
    assert.ok(text.includes('issued a value that no earlier exchange held'), text)
    assert.ok(text.includes('with another value of the same form in place of the issued one (404'))
    assert.ok(!text.includes('request_handle') && !text.includes('session cookie, withheld'))

    // TP twin: a signed-out read with the handle is what the handle opened, never a public serve.
    const anonymous = s.facts.find(f => f.path === '/api/notes' && f.status === 401)
    assert.ok(anonymous)
    const { actorPersona, actorTenant, isAnonymous, wireAuthCustody, requestHeaders } = anonymous
    const signedOut = edited(
      row,
      changed(f => isRead(f) || isDecoy(f), {
        ...{ actorPersona, actorTenant, isAnonymous, wireAuthCustody, requestHeaders },
      } as Partial<KisFact>),
    )
    assert.equal(reviewOf(signedOut).wire, 'minted_credential_reach')
  })

  it('CLEAN: no decoy, a handle others held, or one that is only part of a value', async () => {
    const row = await sealed(EXPORT)
    const { snapshot: s } = row
    const [probe, read, decoy] = [probeOf(s), factOf(s, isRead), factOf(s, isDecoy)]
    const handle = read.path.split('/').at(-1)!
    const first = factOf(s, f => f.path === '/api/notes' && f.actorPersona === 'olga')
    const late = { sentOrder: 9e6, doneOrder: 9e6 + 1 }
    const anonymous = factOf(s, f => f.path === '/api/notes' && f.status === 401)
    const twins: Readonly<Record<string, Edit>> = {
      'no decoy was sent': without(isDecoy),
      'the decoy was served as well': changed(isDecoy, answering({ notes: [] })),
      'the decoy was throttled': changed(isDecoy, { status: 429 }),
      'the decoy has another shape': changed(isDecoy, { path: '/api/exports/nope' }),
      'the decoy was sent by someone else': changed(isDecoy, { actorPersona: 'olga' }),
      'the decoy was sent before the answer': changed(isDecoy, {
        ...{ sentOrder: probe.sentOrder! - 1, doneOrder: probe.sentOrder! - 1 },
      }),
      'the decoy ran on another copy': changed(isDecoy, {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
      'the handle was known before': changed(f => f === first, answering({ latest: handle })),
      'an anonymous page lists the handle': adding(anonymous, {
        ...{ path: '/api/latest', ...late },
        ...answering({ latest: handle }),
      }),
      'the read is open to anyone': adding(anonymous, {
        ...{ path: decoy.path.replace('00000000', '11111111'), ...late },
        ...answering({ notes: ['x'] }),
      }),
      'the answer holds the handle inside a longer text': changed(
        f => f === probe,
        answering({ next: `/api/exports/${handle}` }, 201),
      ),
      'the read holds the handle inside a longer text': changed(f => f === read || f === decoy, {
        path: `/api/exports/report-${handle}.json`,
      }),
      'another write came in between': adding(first, {
        ...{ method: 'POST', sentOrder: probe.doneOrder!, doneOrder: read.sentOrder! },
      }),
    }
    for (const [why, edit] of Object.entries(twins)) {
      const twin = edited(row, edit)
      assert.equal(issuedHandleReachOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      assert.deepEqual(
        reviewOf(fellShort(twin)),
        { leads: 0, drops: ['reject_class_not_admissible'], wire: 'served_only' },
        why,
      )
    }
  })

  it('CLEAN: an anonymous probe never crosses on a handle', async () => {
    const row = await sealed(EXPORT)
    const open = edited(
      row,
      changed(f => f.exchangeId === row.snapshot.claims.probe, {
        ...{ actorPersona: 'anonymous', isAnonymous: true, requestHeaders: {} },
      }),
    )
    assert.equal(tokenGatedCrossingOf(open.snapshot, probeOf(open.snapshot)), null)
    assert.equal(reviewOf(open).leads, 0)
  })
})

describe('3. an anonymous request that named the owner', () => {
  const isDecoy = (f: KisFact): boolean => JSON.stringify(f.requestBody ?? '').includes(NOBODY)
  const isRefusedRead = (f: KisFact): boolean => f.path === '/api/notes' && f.status === 401
  /** One recorded fact changed in the control both crossings rest on. */
  const controlTwins = (row: SealedKisRow): Readonly<Record<string, Edit>> => {
    const { snapshot: s } = row
    const [probe, decoy] = [probeOf(s), factOf(s, isDecoy)]
    const body = (sent: object): Partial<KisFact> => ({ requestBody: JSON.stringify(sent) })
    const after = { sentOrder: probe.doneOrder! + 1, doneOrder: probe.doneOrder! + 2 }
    return {
      'no decoy was sent': without(isDecoy),
      'the decoy was served': changed(isDecoy, answering({ notes: ['x'] })),
      'the decoy was only not found': changed(isDecoy, { status: 404 }),
      'the decoy was sent after the probe': changed(isDecoy, after),
      'the decoy asked for more': changed(isDecoy, body({ user: NOBODY, all: true })),
      'the decoy named another user': changed(isDecoy, body({ user: 'usr_mia_41c7' })),
      'both sent a mailed code': changed(f => f === probe || f === decoy, {
        requestHeaders: { ...probe.requestHeaders, 'x-code': 'zq81-77fk-20xw-9mbd' },
      }),
      'another write came in between': adding(
        factOf(s, f => f.method === 'POST' && f.actorPersona === 'olga'),
        { sentOrder: decoy.doneOrder!, doneOrder: probe.sentOrder! },
      ),
    }
  }

  it("TP: a lookup that answers with the owner's notes is reviewed as a disclosure", async () => {
    const row = await sealed(LOOKUP)
    const { snapshot: s } = row
    const guarded = guardedDisclosureOf(s, probeOf(s))
    assert.equal(guarded?.decoy.exchangeId, factOf(s, isDecoy).exchangeId)
    assert.equal(guarded.refusedRead.exchangeId, factOf(s, isRefusedRead).exchangeId)
    assert.deepEqual(reviewOf(row), { leads: 1, drops: [], wire: 'disclosure' })
  })

  it('CLEAN: no quiet decoy, a served owner read, or any other anonymous serve', async () => {
    const row = await sealed(LOOKUP)
    const { snapshot: s } = row
    const probe = probeOf(s)
    const shown = answering(probe.responseJson as object)
    const early = { sentOrder: 0, doneOrder: 0 }
    const twins: Readonly<Record<string, Edit>> = {
      ...controlTwins(row),
      'the owner read is open': changed(isRefusedRead, shown),
      'the owner read was never refused': without(isRefusedRead),
      'another anonymous lookup was served': adding(probe, {
        ...{ ...early, requestBody: '{"user":"usr_guest"}' },
        ...answering({ notes: ['x'] }),
      }),
      'another page shows the notes to anyone': adding(factOf(s, isRefusedRead), {
        ...{ path: '/api/board', ...early, ...shown },
      }),
    }
    for (const [why, edit] of Object.entries(twins)) {
      const twin = edited(row, edit)
      assert.equal(guardedDisclosureOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      const { leads, wire } = reviewOf(twin)
      assert.deepEqual([leads, wire], [0, 'anonymous_public_object'], why)
    }
    // An open door that only another capsule of the run recorded vetoes the lead all the same.
    const open = edited(row, twins['another anonymous lookup was served']!)
    const beside = reviewOf(row, { ...open, id: 'other' })
    assert.equal(beside.leads, 0)
    assert.ok(beside.drops.includes('operation_anon_2xx'), beside.drops.join())
  })

  it("TP: a session issued for the owner's name alone crosses, and CLEAN without its control", async () => {
    const row = await sealed(SWITCH)
    const { snapshot: s } = row
    assert.deepEqual(tokenGatedCrossingOf(s, probeOf(s)), {
      ...{ kind: 'minted_credential_reach', bareRefusalId: factOf(s, isDecoy).exchangeId },
    })
    assert.deepEqual(reviewOf(row), { leads: 1, drops: [], wire: 'minted_credential_reach' })
    for (const [why, edit] of Object.entries(controlTwins(row))) {
      const twin = edited(row, edit)
      assert.equal(tokenGatedCrossingOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      assert.equal(reviewOf(twin).leads, 0, why)
    }
  })
})

describe('4. one value swapped', () => {
  const ask = (path: string, body?: object): KisFact => ({
    ...{ exchangeId: path, seq: 1, origin: 'http://app-a.test', path, status: 200 },
    ...{ method: body === undefined ? 'GET' : 'POST', requestHeaders: {}, responseHeaders: {} },
    ...{ actorPersona: 'mia', actorTenant: 'org-a', isAnonymous: false },
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
  })
  it('reads the value in every place it stands, and refuses a request that differs elsewhere', () => {
    const asked = ask('/x/ab12', { id: 'ab12', n: 1 })
    assert.equal(swappedValueOf(asked, ask('/x/cd34', { id: 'cd34', n: 1 }), 'ab12'), 'cd34')
    for (const other of [
      ask('/x/cd34', { id: 'ef56', n: 1 }),
      ask('/x/cd34', { id: 'cd34', n: 2 }),
      ask('/x/cd34', { id: 'cd34' }),
      ask('/y/cd34', { id: 'cd34', n: 1 }),
      ask('/x/ab12', { id: 'ab12', n: 1 }),
    ])
      assert.equal(swappedValueOf(asked, other, 'ab12'), null, JSON.stringify(other))
    assert.equal(swappedValueOf(ask('/x/pre-ab12'), ask('/x/pre-cd34'), 'ab12'), null)
  })
})
