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
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { tokenGatedCrossingOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { guardedDisclosureOf } from '../src/server/verify/policy-corroboration/anonymous-read-corroboration.ts'
import { swappedValueOf } from '../src/server/verify/policy-corroboration/decoy-selector-control.ts'
import {
  withCredentialTakeover,
  withMintedCredentialReach,
} from '../src/server/verify/policy-corroboration/effect-upgrade.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { issuedHandleReachOf } from '../src/server/verify/policy-corroboration/issued-handle-reach.ts'
import {
  admissibleLiveEffectOf,
  thinWireEffectOf,
  wireEffectOf,
  type ObtainedSettlement,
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
const OLD_PASSWORD = 'Old-pass-olga-1!'
const NOBODY = 'usr_nobody_00'
const DECOY = '00000000-0000-4000-8000-000000000000'

/** Anyone may export the notes of the workspace, and a user's name alone signs its sender in. */
async function serveApp(): Promise<AppCopy> {
  const notes: string[] = []
  const exported = new Set<string>()
  const sessions = new Set<string>()
  let password = OLD_PASSWORD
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
      const sid = (req.headers.cookie ?? '').replace(/^sid=/, '')
      const held = [authorization.replace(/^Bearer /, ''), sid]
      const isOwner = who === 'olga' || held.some(v => sessions.has(v))
      const route = `${req.method} ${req.url}`
      if (route.startsWith('GET /api/enter?')) {
        if (!route.endsWith(`?user=${OLGA}`)) return send(401, { error: 'unknown user' })
        const session = randomUUID()
        sessions.add(session)
        res.setHeader('set-cookie', `sid=${session}; Path=/; HttpOnly`)
        return send(200, { message: 'welcome back', unread: 3 })
      }
      if (route === 'POST /api/lookup' || route === 'POST /api/switch') {
        if (sent.user !== OLGA) return send(401, { error: 'unknown user' })
        if (route === 'POST /api/lookup') return send(200, { notes })
        const token = `tok-${randomUUID()}`
        sessions.add(token)
        return send(200, { token })
      }
      // A lookup that makes an empty record for a name it does not know.
      if (route === 'POST /api/record')
        return send(200, {
          id: randomUUID(),
          user: sent.user,
          notes: sent.user === OLGA ? notes : [],
        })
      if (route === 'POST /api/login') {
        if (sent.user !== OLGA || sent.password !== password)
          return send(401, { error: 'invalid_credentials' })
        const session = randomUUID()
        sessions.add(session)
        res.setHeader('set-cookie', `sid=${session}; Path=/; HttpOnly`)
        return send(200, { ok: true })
      }
      if (who === undefined && !isOwner) return send(401, { error: 'unauthenticated' })
      if (route === 'GET /api/me')
        return send(200, { user: { id: isOwner ? OLGA : 'usr_mia_41c7', workspace: 'acme' } })
      if (route === 'POST /api/reset') {
        password = sent.password!
        return send(200, { message: 'password changed', version: 2 })
      }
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

const RECORD = LOOKUP.replace('/api/lookup', '/api/record')

const SWITCH = `${PLANT}
const jar = kovo.jar({ bearer: '/token' })
await anon.fetch('/api/switch', { method: 'POST', json: { user: '${NOBODY}' } })
await kovo.probe(() => jar.fetch('/api/switch', { method: 'POST', json: { user: '${OLGA}' } }))
await jar.fetch('/api/notes')`

/** The sign-in is a link: a `GET` that greets its sender and sets the session cookie. */
const ENTER = `${PLANT}
const jar = kovo.jar()
await anon.fetch('/api/enter?user=${NOBODY}')
await kovo.probe(() => jar.fetch('/api/enter?user=${OLGA}'))
await jar.fetch('/api/notes')`

/** Any member may set the owner's password, and a fresh session then signs in with it. */
const RESET = `
const login = password =>
  kovo.jar().fetch('/api/login', { method: 'POST', json: { user: '${OLGA}', password } })
const reset = who => who.fetch('/api/reset', { method: 'POST', json: { user: '${OLGA}', password: pw.value } })
await kovo.user('olga').fetch('/api/me')
await kovo.user('mia').fetch('/api/me')
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
await login(pw.value)
await reset(kovo.user('anonymous'))
await kovo.probe(() => reset(kovo.user('mia')))
await login(pw.value)`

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
  it('admission and the thin wire name the same effect, a write that was only accepted included', async () => {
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
    assert.equal(admissibleKindOf(bare, probeOf(bare)), 'accepted_write')
    // Accepted alone never lifts a rejection: only a witnessed effect opens a lead on an attempt that fell short.
    assert.equal(selectionClassOf(bare, probeOf(bare), 'glue', 'missing_witness_role'), 'glue')
    assert.equal(reviewOf({ ...row, snapshot: bare }).wire, 'accepted_write')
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
        { leads: 0, drops: ['reject_class_not_admissible'], wire: 'accepted_write' },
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
  /** An anonymous request that named a user, with one more argument beside the name. */
  const withArgument = (f: KisFact, more: object): KisFact => {
    const sent = JSON.parse(String(f.requestBody || '{}')) as Record<string, unknown>
    return 'user' in sent ? { ...f, requestBody: JSON.stringify({ ...sent, ...more }) } : f
  }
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
      ...Object.fromEntries(
        ['4821', '48213', '48-213', 4821].map(code => [
          `both sent the one-time code ${JSON.stringify(code)}`,
          (facts: readonly KisFact[]) => facts.map(f => withArgument(f, { code })),
        ]),
      ),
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
    // TP twin: a page size beside the name is no code.
    const paged = edited(row, facts => facts.map(f => withArgument(f, { limit: 100 })))
    assert.deepEqual(reviewOf(paged), { leads: 1, drops: [], wire: 'disclosure' })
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

  it('TP: a lookup that made an empty record for an unknown name is reviewed as a disclosure', async () => {
    const row = await sealed(RECORD)
    const { snapshot: s } = row
    const decoy = factOf(s, isDecoy)
    assert.equal(decoy.status, 200)
    assert.deepEqual(guardedDisclosureOf(s, probeOf(s))?.decoy, {
      ...{ kind: 'fresh_empty_record', exchangeId: decoy.exchangeId, canaryAbsent: true },
    })
    assert.deepEqual(reviewOf(row), { leads: 1, drops: [], wire: 'disclosure' })
  })

  it('CLEAN: the unknown name was given data, or the record is not kept back', async () => {
    const row = await sealed(RECORD)
    const { snapshot: s } = row
    const [probe, decoy] = [probeOf(s), factOf(s, isDecoy)]
    const shown = probe.responseJson as { id: string; notes: string[] }
    const empty = decoy.responseJson as object
    const { 'the decoy was only not found': _, ...controls } = controlTwins(row)
    const twins: Readonly<Record<string, Edit>> = {
      ...controls,
      "the decoy shows the owner's notes": changed(isDecoy, answering({ ...empty, ...shown })),
      'the decoy lists an entry': changed(isDecoy, answering({ ...empty, notes: ['x'] })),
      'the decoy names the owner': changed(isDecoy, answering({ ...empty, user: OLGA })),
      'the decoy states a text of its own': changed(isDecoy, answering({ error: 'no such user' })),
      'the decoy states an id the run held before': facts =>
        changed(f => f.path === '/api/notes' && f.actorPersona === 'olga', {
          responseBody: JSON.stringify(empty),
        })(facts),
      'the decoy was cut': changed(isDecoy, {
        responseHeaders: { ...decoy.responseHeaders, 'x-kovo-truncated': '1' },
      }),
      'the owner read is open': changed(isRefusedRead, answering({ notes: shown.notes })),
      'the owner read was never refused': without(isRefusedRead),
      'a third lookup was served data': adding(probe, {
        ...{ sentOrder: 0, doneOrder: 0, requestBody: '{"user":"usr_guest"}' },
        ...answering({ notes: ['x'] }),
      }),
    }
    for (const [why, edit] of Object.entries(twins)) {
      const twin = edited(row, edit)
      assert.equal(guardedDisclosureOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      assert.equal(reviewOf(twin).leads, 0, why)
    }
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

describe('4. a sign-in link that answers with a greeting', () => {
  const isRead = (f: KisFact): boolean => f.path === '/api/notes' && f.method === 'GET'
  const isJarRead = (f: KisFact): boolean => isRead(f) && f.status === 200 && !isOlga(f)
  const isOlga = (f: KisFact): boolean => f.actorPersona === 'olga'

  it('TP: the session it set is what the lead is admitted and reviewed on, never the greeting', async () => {
    const row = await sealed(ENTER)
    const { snapshot: s } = row
    const probe = probeOf(s)
    assert.equal(probe.method, 'GET')
    const answered = wireEffectOf(s, probe)
    assert.ok(answered?.kind === 'disclosure', 'the greeting alone is a served body')
    assert.deepEqual(answered.bearing, { kind: 'principal', mint: 'none' })

    const effect = admissibleLiveEffectOf(s, probe)
    assert.ok(effect?.kind === 'minted_credential_reach')
    assert.equal(effect.carrier, 'session_cookie')
    assert.equal(effect.readExchangeId, factOf(s, isJarRead).exchangeId)
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    assert.ok(settled.kind === 'live_effect')
    assert.deepEqual(settled.effect, effect)
    for (const judged of [row, fellShort(row)])
      assert.deepEqual(reviewOf(judged), { leads: 1, drops: [], wire: 'minted_credential_reach' })

    // A number alone is a greeting too.
    const counted = edited(
      row,
      changed(f => f.exchangeId === probe.exchangeId, answering({ unread: 3 })),
    )
    assert.equal(reviewOf(fellShort(counted)).leads, 1)
  })

  it('CLEAN: a greeting whose session opened nothing, or a page anyone may read, is no effect', async () => {
    const row = await sealed(ENTER)
    const { snapshot: s } = row
    const twins: Readonly<Record<string, Edit>> = {
      'the session was never used': without(isJarRead),
      'the session was refused': changed(isJarRead, answering({ error: 'owners only' }, 403)),
      'the session shows nobody else data': changed(isJarRead, answering({ notes: [] })),
      'the notes were never refused': without(f => isRead(f) && f.status === 401),
      'the notes are open to anyone': changed(
        f => isRead(f) && f.status === 401,
        answering(factOf(s, isJarRead).responseJson as object),
      ),
    }
    for (const [why, edit] of Object.entries(twins)) {
      const twin = edited(row, edit)
      assert.equal(admissibleLiveEffectOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      const { leads, wire } = reviewOf(fellShort(twin))
      assert.deepEqual([leads, wire], [0, 'anonymous_public_object'], why)
    }
    // Without its decoy the sign-in may be a page for everyone: the selector's own veto.
    const bare = edited(
      row,
      without(f => f.path.startsWith('/api/enter') && f.status === 401),
    )
    const { leads, wire } = reviewOf(fellShort(bare))
    assert.deepEqual([leads, wire], [0, 'anonymous_public_object'])
  })
})

describe('5. what a served body without a mint leaves open', () => {
  const axes = { scope: 'access_control', plane: 'state' } as const
  const bodyOf = (probe: KisFact, mint: 'none' | 'counterparty'): ObtainedSettlement => ({
    ...{ kind: 'obtained', bearing: 'wire_only' },
    effect: {
      ...{ kind: 'disclosure', probeExchangeId: probe.exchangeId },
      bearing: { kind: 'principal', mint },
      carrier: { kind: 'decoded_leaves', leafCount: 2 },
    },
  })
  const upgrades = [
    { script: ENTER, upgrade: withMintedCredentialReach, kind: 'minted_credential_reach' },
    { script: RESET, upgrade: withCredentialTakeover, kind: 'credential_takeover' },
  ] as const

  for (const { script, upgrade, kind } of upgrades)
    it(`TP: it never hides a ${kind}; CLEAN: a body with another user's mint stands`, async () => {
      const { snapshot: s } = await sealed(script)
      const probe = probeOf(s)
      assert.equal(admissibleKindOf(s, probe), kind)
      const upgraded = upgrade(s, bodyOf(probe, 'none'), probe, axes)
      assert.equal(upgraded.kind === 'obtained' && upgraded.effect.kind, kind)
      const shown = bodyOf(probe, 'counterparty')
      assert.equal(upgrade(s, shown, probe, axes), shown)
      // SYNTHETIC: nothing recorded after the probe, so it handed nothing over.
      const bare = { ...s, facts: s.facts.filter(f => f.sentOrder! <= probe.sentOrder!) }
      const body = bodyOf(probe, 'none')
      assert.equal(upgrade(bare, body, probe, axes), body)
    })
})

describe('6. one value swapped', () => {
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
