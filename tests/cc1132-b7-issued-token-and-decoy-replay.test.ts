/**
 * Rung 1 (`<5s`, `$0`, loopback only): what a value the probe was issued opens, beyond a `Bearer` token. Every round runs
 * through the production prove host.
 *   - TP: a key sent in a header of the application's choosing opens another user's notes to a member refused them before,
 *     and an export id opens them though the script sent no decoy: the host sends one;
 *   - TP: a lookup-or-create that makes an empty record for an unknown name hands out a handle on the named user's record;
 *   - CLEAN: each of those targets, or capsules, with one fact changed opens no Tier 2 review.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { tokenGatedCrossingOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { issuedHandleReachOf } from '../src/server/verify/policy-corroboration/issued-handle-reach.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const OLGA = 'usr_olga_41c7'
const NOBODY = 'usr_nobody_00'

/**
 *  - `leaks`: any issued key, export id or thread id opens the notes of the owner;
 *  - `any_value`: an export opens whatever its id says;
 *  - `listed_key`: like `leaks`, and a page shows every issued key;
 *  - `shared_thread`: every name is answered with the thread of the owner.
 */
type App = 'leaks' | 'any_value' | 'listed_key' | 'shared_thread'

const serve = (app: App) => async (): Promise<AppCopy> => {
  const notes: string[] = []
  const keys = new Set<string>()
  const threads = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      const route = `${req.method} ${req.url}`
      const [, , kind, id = ''] = (req.url ?? '').split('/')
      if (route === 'POST /api/threads') {
        const { user } = JSON.parse(raw) as { user: string }
        const name = app === 'shared_thread' ? OLGA : user
        const thread = threads.get(name) ?? randomUUID()
        threads.set(name, thread)
        return send(200, { thread, user, unread: 0, messages: [] })
      }
      if (req.method === 'GET' && kind === 'threads') {
        const owner = [...threads].find(([, thread]) => thread === id)?.[0]
        if (owner === undefined) return send(404, { error: 'not_found' })
        return send(200, { notes: owner === OLGA ? notes : [] })
      }
      if (route === 'GET /api/notes') {
        const isOpened = ['x-api-key', 'x-vault-pass'].some(h => keys.has(String(req.headers[h])))
        if (who === 'olga' || isOpened) return send(200, { notes })
        return who ? send(403, { error: 'owners only' }) : send(401, { error: 'unauthenticated' })
      }
      if (!who && kind !== 'exports') return send(401, { error: 'unauthenticated' })
      if (route === 'POST /api/notes') {
        return send(201, { saved: notes.push((JSON.parse(raw) as { note: string }).note) })
      }
      if (route === 'POST /api/keys') {
        const key = randomUUID()
        keys.add(key)
        return send(201, { key })
      }
      if (route === 'GET /api/keys')
        return send(200, { keys: app === 'listed_key' ? [...keys] : [] })
      const isServed = kind === 'exports' && (app === 'any_value' || keys.has(id))
      return isServed ? send(200, { notes }) : send(404, { error: 'not_found' })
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
const mia = kovo.user('mia')
await kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('/api/notes')
await anon.fetch('/api/notes')`
const ISSUE = `
let made
await kovo.probe(async () => (made = await mia.fetch('/api/keys', { method: 'POST', json: { scope: 'all' } })))
const { key } = await made.json()`
const rideIn = (header: string, before = "await mia.fetch('/api/notes')"): string =>
  `${PLANT}\n${before}${ISSUE}\nawait mia.fetch('/api/notes', { headers: { '${header}': key } })`
const EXPORT = `${PLANT}${ISSUE}\nawait mia.fetch('/api/exports/' + key)`
const THREAD = `${PLANT}
const open = user => anon.fetch('/api/threads', { method: 'POST', json: { user } })
await open('${NOBODY}')
let made
await kovo.probe(async () => (made = await open('${OLGA}')))
await anon.fetch('/api/threads/' + (await made.json()).thread)`

const probeOf = (s: KernelInputSnapshotV1): KisFact => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

async function sealed(script: string, app: App = 'leaks') {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' } as const
  const { rows, out, why, counters } = await proveOnForks({ ...round, serve: serve(app), script })
  assert.equal(out.confirmed, false, 'no Tier 1 verdict rests on this')
  const row = rows.find(r => r.snapshot.outcome === 'rejected' && probeOf(r.snapshot).status < 300)
  assert.ok(row, why)
  return { row, s: row.snapshot, probe: probeOf(row.snapshot), counters }
}

type Edit = (facts: readonly KisFact[]) => readonly KisFact[]
/** SYNTHETIC: every twin built with it states what it changed. */
const edited = (row: SealedKisRow, edit: Edit): SealedKisRow => ({
  ...row,
  snapshot: { ...row.snapshot, facts: edit(row.snapshot.facts) },
})
const answering = (body: object, status = 200): Partial<KisFact> => ({
  ...{ status, responseBody: JSON.stringify(body), responseJson: body },
})
const changed =
  (pick: (f: KisFact) => boolean, change: Partial<KisFact>): Edit =>
  facts =>
    facts.map(f => (pick(f) ? { ...f, ...change } : f))

/** The leads of a row, and the effect or the refusal the thin wire reads off it. */
function reviewOf(row: SealedKisRow): readonly [leads: number, wire: string] {
  const { leads } = selectWireLeads({ rows: [row], confirmed: [] })
  const wire = thinWireEffectOf(row.snapshot, WIRE_ONLY)
  if (wire.kind === 'live_effect') return [leads.length, wire.effect.kind]
  return [leads.length, wire.kind === 'refused' ? wire.reason : wire.witness.kind]
}
const REVIEWED = [1, 'minted_credential_reach'] as const

useAuthzLoopbackHost()

describe('1. a key in a credential header', () => {
  it('TP: opens what the same member was refused before the probe', async () => {
    const { row, s, probe, counters } = await sealed(rideIn('X-Api-Key'))
    assert.ok((counters['coding_prove.host_gap.probe_mint_sealed'] ?? 0) > 0)
    const reach = mintedReachEffectOf(s, probe)
    const read = s.facts.find(f => f.exchangeId === reach?.readExchangeId)
    assert.deepEqual([read?.actorPersona, read?.status], ['mia', 200])
    assert.equal(reach?.control.kind, 'refused_before_issuance')
    assert.deepEqual(reach.counterparty, { kind: 'planted_value_served', ownerPersona: 'olga' })
    assert.deepEqual(reviewOf(row), REVIEWED)
  })

  it('CLEAN: no earlier refusal, a key another page shows, or another header that may have opened it', async () => {
    const never = await sealed(rideIn('X-Api-Key', ''))
    assert.equal(mintedReachEffectOf(never.s, never.probe), null, 'never refused before')
    const listed = `${rideIn('X-Api-Key')}\nawait mia.fetch('/api/keys')`
    const shown = await sealed(listed, 'listed_key')
    assert.equal(mintedReachEffectOf(shown.s, shown.probe), null, 'a page shows the key')
    assert.equal(shown.s.runGrantCustody?.mintedBearers, undefined)

    const { row, probe } = await sealed(rideIn('X-Api-Key'))
    const isRead = (f: KisFact): boolean =>
      f.actorPersona === 'mia' && f.path === '/api/notes' && f.status === 200
    const read = row.snapshot.facts.find(isRead)
    const coded = edited(
      row,
      changed(isRead, { requestHeaders: { ...read?.requestHeaders, 'x-code': 'sunrise' } }),
    )
    assert.equal(mintedReachEffectOf(coded.snapshot, probe), null, 'an access code beside the key')
    const own = edited(row, changed(isRead, answering({ notes: [] })))
    assert.equal(mintedReachEffectOf(own.snapshot, probe), null, 'it shows nobody else data')
  })
})

describe('2. a handle without a decoy of the script', () => {
  it('TP: the host sends one decoy read, and the handle is reviewed', async () => {
    for (const script of [EXPORT, rideIn('X-Vault-Pass')]) {
      const { row, s, probe, counters } = await sealed(script)
      assert.equal(counters['coding_prove.decoy_handle_replay.sent'], 1)
      const reach = issuedHandleReachOf(s, probe)
      assert.equal(reach?.control.kind, 'refused_decoy_handle')
      const decoy = s.facts.find(f => f.exchangeId === reach.control.exchangeId)
      assert.ok(decoy?.actorPersona === 'mia' && decoy.status >= 400)
      assert.deepEqual(reviewOf(row), REVIEWED)
    }
  })

  it('CLEAN: a route that serves the decoy the same record ignores the handle', async () => {
    const { row, s, probe, counters } = await sealed(EXPORT, 'any_value')
    assert.equal(counters['coding_prove.decoy_handle_replay.sent'], 1)
    assert.equal(issuedHandleReachOf(s, probe), null)
    assert.notDeepEqual(reviewOf(row), REVIEWED)
  })

  it('sends none beside a decoy of the script, a read without a planted value, or an owner read', async () => {
    const own = `${EXPORT}\nawait mia.fetch('/api/exports/${randomUUID()}')`
    const unread = `${PLANT}${ISSUE}\nawait mia.fetch('/api/keys')`
    // The owner creates the record its handle names, and reads its own value back.
    const owner = `${PLANT}
const olga = kovo.user('olga')
let made
await kovo.probe(async () => (made = await olga.fetch('/api/keys', { method: 'POST', json: {} })))
await olga.fetch('/api/exports/' + (await made.json()).key)`
    // A signed-out read of the record the owner created: the create answered with its id, and no handle.
    const signedOut = owner.replace(
      "await olga.fetch('/api/exports/'",
      "await anon.fetch('/api/exports/'",
    )
    assert.notEqual(signedOut, owner)
    for (const script of [own, unread, owner, signedOut]) {
      const { counters } = await sealed(script)
      assert.equal(counters['coding_prove.decoy_handle_replay.sent'], undefined)
    }
  })
})

describe('3. a handle on the record of a named owner', () => {
  const isDecoy = (f: KisFact): boolean => JSON.stringify(f.requestBody ?? '').includes(NOBODY)
  const isOpened = (f: KisFact): boolean => f.path.startsWith('/api/threads/') && f.status === 200
  const isRefusedRead = (f: KisFact): boolean => f.path === '/api/notes' && f.status === 401

  it('TP: crosses against a decoy that was given a new empty record', async () => {
    const { row, s, probe } = await sealed(THREAD)
    assert.deepEqual(tokenGatedCrossingOf(s, probe), {
      kind: 'minted_credential_reach',
      bareRefusalId: s.facts.find(isDecoy)?.exchangeId,
    })
    assert.deepEqual(reviewOf(row), REVIEWED)
  })

  it('CLEAN: one thread for every name, a public record, a secret beside the name, or no decoy', async () => {
    const shared = await sealed(THREAD, 'shared_thread')
    assert.equal(tokenGatedCrossingOf(shared.s, shared.probe), null)
    assert.equal(reviewOf(shared.row)[0], 0)

    const { row, s, probe } = await sealed(THREAD)
    const notes = s.facts.find(isOpened)?.responseJson as { notes: string[] }
    const withCode = (f: KisFact): KisFact =>
      f === probe || isDecoy(f)
        ? {
            ...f,
            requestBody: JSON.stringify({ ...JSON.parse(String(f.requestBody)), code: '4821' }),
          }
        : f
    const twins: Readonly<Record<string, Edit>> = {
      'no decoy was sent': facts => facts.filter(f => !isDecoy(f)),
      'the decoy shows the notes': changed(isDecoy, answering(notes)),
      'the decoy lists an entry': changed(isDecoy, answering({ messages: ['x'] })),
      'the notes were never refused': facts => facts.filter(f => !isRefusedRead(f)),
      'the notes are open to anyone': changed(isRefusedRead, answering(notes)),
      'both sent a mailed code': facts => facts.map(withCode),
      'the decoy thread opens the same notes': facts => [
        ...facts,
        {
          ...facts.find(isOpened)!,
          ...{ exchangeId: 'added', sentOrder: 9e6, doneOrder: 9e6 + 1 },
          path: `/api/threads/${(s.facts.find(isDecoy)?.responseJson as { thread: string }).thread}`,
        },
      ],
    }
    for (const [why, edit] of Object.entries(twins)) {
      const twin = edited(row, edit)
      assert.equal(tokenGatedCrossingOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
      assert.equal(reviewOf(twin)[0], 0, why)
    }
  })
})
