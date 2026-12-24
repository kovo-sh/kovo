/**
 * PULSE5-P0 Rung-1 guards (`<5s`, `$0`, zero LLM, hermetic):
 *  1. Vault custody: an explicit `custody` (`recon_only` / `prove_lane`) persists in the `.lifecycle` sidecar across
 *     `createProjectPersona` / `updateProjectPersona` (an omitted one keeps the stored policy), and a JSON persona file's
 *     `custody` reaches the vault create input (an unknown policy fails closed).
 *  2. Sidecar-less explore filter: an all-`shared_any` roster with an `admin` beside two non-elevated members explores
 *     without the admin, a `--prove` round's view is untouched, and an `admin` + `member` pair keeps both.
 *  3. Lazy self read-back: an unscoped integer own id (`/api/users/me` parent `/api/users`) refusing a write in an
 *     unrelated collection triggers ONE `GET /api/users/<id>` through the broker; the attested record scopes the id, so
 *     `/api/timesheets/3` and `/api/customers/3` reach the app while `/api/users/3` stays refused pre-wire. Clean twins:
 *     a lookalike read-back keeps the veto, and a namespace parent (`/api` of `/api/me`) is never read back.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, test } from 'node:test'

import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { createPersona, type PersonaCustodyPolicy, updatePersona } from '../src/domain.ts'
import {
  createProjectPersona,
  type ResolvedPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { Store } from '../src/server/store.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'

const ORIGIN = 'https://app.pulse5-custody.example'

function openStore(t: test.TestContext): { store: Store; projectId: string; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pulse5-custody-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Pulse5 custody',
    seeds: [ORIGIN],
    environment: 'public',
  })
  return { store, projectId, dir }
}

describe('vault custody: an explicit custody policy persists across create / update', () => {
  const create = (
    store: Store,
    projectId: string,
    handle: string,
    custody?: PersonaCustodyPolicy,
  ) =>
    createProjectPersona(
      store,
      createPersona.parse({
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'member' },
        ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: `tok-${handle}-aaaa` },
        ...(custody ? { custody } : {}),
      }),
    ).id
  const edit = (store: Store, projectId: string, personaId: string, extra: object) =>
    updateProjectPersona(
      store,
      updatePersona.parse({
        ...{ requestId: randomUUID(), projectId, personaId, roleLabel: 'member' },
        ...{ originAllowlist: [ORIGIN], authKind: 'bearer' },
        ...extra,
      }),
    )
  const custodyOf = (store: Store, projectId: string, id: string) => {
    const [p] = resolveRunPersonas(store, projectId, [id]).values()
    return { custody: p?.custody, lifecycle: p?.lifecycle }
  }

  it('create persists recon_only / prove_lane; an omitted policy stays shared_any', t => {
    const { store, projectId } = openStore(t)
    const recon = create(store, projectId, 'recon_seat', 'recon_only')
    const prove = create(store, projectId, 'prove_seat', 'prove_lane')
    const plain = create(store, projectId, 'plain_seat')
    assert.deepEqual(custodyOf(store, projectId, recon), {
      custody: 'recon_only',
      lifecycle: 'shared',
    })
    assert.deepEqual(custodyOf(store, projectId, prove), {
      custody: 'prove_lane',
      lifecycle: 'shared',
    })
    assert.deepEqual(custodyOf(store, projectId, plain), {
      custody: 'shared_any',
      lifecycle: 'shared',
    })
  })

  it('update keeps an omitted policy (rotation included), sets an explicit one, and a lifecycle edit implies one', t => {
    const { store, projectId } = openStore(t)
    const id = create(store, projectId, 'edit_seat', 'recon_only')
    edit(store, projectId, id, { secret: 'tok-rotated-bbbb' })
    assert.deepEqual(custodyOf(store, projectId, id), {
      custody: 'recon_only',
      lifecycle: 'shared',
    })
    edit(store, projectId, id, { custody: 'prove_lane' })
    assert.deepEqual(custodyOf(store, projectId, id), {
      custody: 'prove_lane',
      lifecycle: 'shared',
    })
    edit(store, projectId, id, { lifecycle: 'round_owned_disposable' })
    assert.deepEqual(custodyOf(store, projectId, id), {
      custody: 'round_disposable_pool',
      lifecycle: 'round_owned_disposable',
    })
    edit(store, projectId, id, { lifecycle: 'shared', custody: 'recon_only' })
    assert.deepEqual(custodyOf(store, projectId, id), {
      custody: 'recon_only',
      lifecycle: 'shared',
    })
  })

  it('a JSON persona file custody reaches the vault create input; an unknown policy fails closed', t => {
    const { store, projectId, dir } = openStore(t)
    const file = (name: string, body: object) => {
      const path = join(dir, name)
      writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
      chmodSync(path, 0o600)
      return path
    }
    const ok = file('recon.json', { secret: 'tok-file-cccc', custody: 'recon_only' })
    const parsed = loadPersonaFile(`recon_file:${ok}`, [ORIGIN])
    assert.equal(parsed.custody, 'recon_only')
    const id = createProjectPersona(store, cliPersonaCreateInput(parsed, projectId)).id
    assert.deepEqual(custodyOf(store, projectId, id), {
      custody: 'recon_only',
      lifecycle: 'shared',
    })
    const bare = file('bare.json', { secret: 'tok-file-dddd' })
    assert.equal(loadPersonaFile(`bare_file:${bare}`, [ORIGIN]).custody, undefined)
    const bad = file('bad.json', { secret: 'tok-file-eeee', custody: 'everyone' })
    assert.throws(() => loadPersonaFile(`bad_file:${bad}`, [ORIGIN]), /"custody" must be one of/)
  })
})

describe('sidecar-less explore filter: elevated shared_any accounts stay out beside two non-elevated actors', () => {
  const persona = (id: string, role: string | null, authenticated = true) => ({
    id,
    role,
    authenticated,
  })

  it('admin + 2 members (no recon_only seat) explores without the admin', () => {
    const roster = [
      persona('admin', 'admin'),
      persona('member_a', 'member'),
      persona('member_b', 'member'),
    ]
    assert.deepEqual(
      exploreReconPersonasOf(roster).map(p => p.id),
      ['member_a', 'member_b'],
    )
    const withAnon = [...roster, persona('anonymous', null, false)]
    assert.deepEqual(
      exploreReconPersonasOf(withAnon).map(p => p.id),
      ['member_a', 'member_b', 'anonymous'],
    )
  })

  it('admin + member keeps both (the two-account differential floor)', () => {
    const roster = [persona('admin', 'admin'), persona('member', 'member')]
    assert.deepEqual(
      exploreReconPersonasOf(roster).map(p => p.id),
      ['admin', 'member'],
    )
  })

  it('an explicit prove_lane / recon_only declaration is never treated as elevated shared_any', () => {
    const roster = [
      { ...persona('admin', 'admin'), custody: 'recon_only' as const },
      persona('member_a', 'member'),
      persona('member_b', 'member'),
    ]
    assert.deepEqual(
      exploreReconPersonasOf(roster).map(p => p.id),
      ['admin', 'member_a', 'member_b'],
    )
  })
})

const noTruncation = { event: () => assert.fail('no truncation') }
const json = (value: Record<string, unknown>) => ({
  body: JSON.stringify(value),
  mediaType: 'application/json',
})
const get = (handle: string, pathAndQuery: string) => ({
  ...{ runKey: 'r', handle, origin: ORIGIN, pathAndQuery, method: 'GET', status: 200 },
})

/** Owner (id 2) and member (id 3) read a caller-relative identity route. */
function attest(path: string): PersonaSelfPrincipalLedger {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['owner', 2],
    ['member', 3],
  ] as const)
    ledger.observe(
      get(handle, path),
      json({ id, username: handle, email: `${handle}@example.test` }),
      noTruncation,
    )
  return ledger
}

describe('ledger: one lazy read-back path before the unscoped own-principal veto', () => {
  it('names <selfReadParent>/<id> once; an attested record scopes the id', () => {
    const ledger = attest('/api/users/me')
    assert.equal(
      ledger.selfReadBackPath('r', 'member', 'GET', '/api/timesheets/3'),
      null,
      'safe method',
    )
    assert.equal(
      ledger.selfReadBackPath('r', 'member', 'PATCH', '/api/users/3'),
      null,
      'own record collection',
    )
    assert.equal(
      ledger.selfReadBackPath('r', 'member', 'PATCH', '/api/timesheets/3'),
      '/api/users/3',
    )
    assert.equal(
      ledger.selfReadBackPath('r', 'member', 'PATCH', '/api/customers/3'),
      null,
      'read back once',
    )
    const record = { id: 3, username: 'member', email: 'member@example.test', is_active: true }
    ledger.observe(get('member', '/api/users/3'), json(record), noTruncation)
    assert.equal(
      ledger.ownPrincipalMutationDenial('r', 'member', 'PATCH', '/api/timesheets/3'),
      null,
    )
    assert.equal(
      ledger.ownPrincipalMutationDenial('r', 'member', 'PATCH', '/api/customers/3'),
      null,
    )
    assert.match(
      ledger.ownPrincipalMutationDenial('r', 'member', 'PATCH', '/api/users/3') ?? '',
      /principal id 3/,
    )
    ledger.disposeRun('r')
  })

  it('clean twin: a lookalike read-back keeps the veto; a namespace parent is never read back', () => {
    const ledger = attest('/api/users/me')
    assert.equal(
      ledger.selfReadBackPath('r', 'member', 'PATCH', '/api/timesheets/3'),
      '/api/users/3',
    )
    ledger.observe(get('member', '/api/users/3'), json({ id: 3, name: 'row three' }), noTruncation)
    assert.match(
      ledger.ownPrincipalMutationDenial('r', 'member', 'PATCH', '/api/timesheets/3') ?? '',
      /id 3/,
    )
    const namespace = attest('/api/me')
    assert.equal(namespace.selfReadBackPath('r', 'member', 'PATCH', '/api/timesheets/3'), null)
    assert.match(
      namespace.ownPrincipalMutationDenial('r', 'member', 'PATCH', '/api/timesheets/3') ?? '',
      /id 3/,
    )
  })
})

test('broker loopback: the lazy GET /api/users/3 admits unrelated rows 3 and keeps /api/users/3 refused', async t => {
  const runId = `run-${randomUUID()}`
  const userOf: Readonly<Record<string, number>> = { owner_tok_aaaa: 2, member_tok_cccc: 3 }
  const persona = (handle: string, secret: string): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret, canaryMarkers: [] },
  })
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([
      ['owner', persona('owner', 'owner_tok_aaaa')],
      ['member', persona('member', 'member_tok_cccc')],
    ]),
  }
  const wire: string[] = []
  const public4: PublicAddress = { address: '93.184.216.34', family: 4 }
  const broker = new RequestBroker({
    storage: {
      insertSecondOrderCanary: () => assert.fail('no canary'),
      event: () => {},
    } as unknown as SecondOrderStore,
    resolve: async () => [public4],
    mintIsolatedSession: async () => assert.fail('no isolated session'),
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      wire.push(`${options?.method ?? 'GET'} ${url.pathname}`)
      const headers = { 'content-type': 'application/json' }
      const id = userOf[token]
      if (id === undefined) return { status: 401, headers, body: '{"detail":"unauthenticated"}' }
      const user = (n: number) => ({ id: n, username: `user${n}`, email: `user${n}@example.test` })
      if (url.pathname === '/api/users/me')
        return { status: 200, headers, body: JSON.stringify(user(id)) }
      if (url.pathname === '/api/users/3')
        return { status: 200, headers, body: JSON.stringify(user(3)) }
      return { status: 200, headers, body: '{"ok":true}' }
    },
  })
  t.after(() => broker.disposeRun(runId))
  const send = (p: string, method: 'GET' | 'PATCH', pathAndQuery: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        persona: p,
        runId,
        assignmentId: 'a1',
        method,
        pathAndQuery,
      },
      grant,
      AbortSignal.timeout(2_000),
    )
  for (const p of ['owner', 'member'])
    assert.equal((await send(p, 'GET', '/api/users/me')).status, 200)
  wire.length = 0
  assert.equal((await send('member', 'PATCH', '/api/timesheets/3')).status, 200)
  assert.equal((await send('member', 'PATCH', '/api/customers/3')).status, 200)
  await assert.rejects(
    send('member', 'PATCH', '/api/users/3'),
    (e: unknown) => e instanceof BrokerDenied && /OWN principal \(principal id 3/.test(e.message),
  )
  assert.deepEqual(
    wire,
    ['GET /api/users/3', 'PATCH /api/timesheets/3', 'PATCH /api/customers/3'],
    'one lazy read-back, then only the unrelated rows reached the app',
  )
})
