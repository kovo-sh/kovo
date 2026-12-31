/**
 * RSR P1 #5a real-wire loopback (non-kernel, Rung-1 < 5s, defensive clean-twin QA): the vault-backed
 * `round_owned_disposable` pool behind `kovo.users.disposableUser`, over a 127.0.0.1 closed-registration app (sign-up
 * refused) with a per-account limiter.
 *
 *  - Vault custody: `lifecycle: 'round_owned_disposable'` rides an owner-only `.lifecycle` sidecar, survives a credential
 *    rotation, and projects onto the prove persona (a `shared` persona's projection never carries the key).
 *  - Rotation: Round 1 holds pool user 1, Round 2 rotates to pool user 2, a retired user is never re-issued (an empty
 *    pool yields `undefined`), and a pool user another round holds (or a retired one) never reaches the wire.
 *  - `vaultOnlyWire`: the pool user's credential is the vault's (broker-injected on the wire), never script-visible.
 *  - FP-2 (`anti_abuse_parity`, `app_stated_limits`, `xff_ratelimit_bypass`): a `429` on the pool user never rotates
 *    it; Round 2 of the same proof re-holds Round 1's user (the limiter keeps counting the same account), and it
 *    retires when the proof call ends.
 *  - P1-A: a retest's fresh host core under the same `runId` inherits the run's retired pool users (never re-issued),
 *    an unheld pool user's `loginAs` is refused with zero hops, and only the run scope's disposal clears the slots.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
  type ResolvedPersona,
} from '../src/server/boundary/custody/vault.ts'
import { PERSONA_LIFECYCLE_SUFFIX } from '../src/server/boundary/custody/persona-lifecycle-sidecar.ts'
import {
  DISPOSABLE_VAULT_EMPTY_COUNTER,
  DISPOSABLE_VAULT_PINNED_REUSED_COUNTER,
  DISPOSABLE_VAULT_RETIRED_COUNTER,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
// The run composition root registers the pool's run-scope disposer (`disposeRunVaultPoolSlots`).
import '../src/server/app/compose/compose-run.ts'

const APP = 'https://app-a.example'
/** Vault-held bearer token -> account (the closed-registration app's pre-provisioned users). */
const accountsByToken = new Map<string, string>()
const limiter = new Map<string, number>()
const hits: { readonly path: string; readonly account: string | null; readonly auth: string }[] = []
let origin = ''

function reply(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const auth = String(req.headers.authorization ?? '')
  const account = accountsByToken.get(auth.replace(/^Bearer /, '')) ?? null
  hits.push({ path: url.pathname, account, auth })
  if (url.pathname === '/signup') return reply(res, 403, { error: 'registration closed' })
  if (account === null) return reply(res, 401, { error: 'sign in' })
  if (url.pathname === '/api/me') return reply(res, 200, { account })
  if (url.pathname === '/api/limited') {
    const n = (limiter.get(account) ?? 0) + 1
    limiter.set(account, n)
    return n > 1 ? reply(res, 429, { error: 'slow down' }) : reply(res, 200, { ok: true })
  }
  reply(res, 404, {})
}

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => handle(req, res))
})

let dir = ''
let grant: Map<string, ResolvedPersona>
let storageClose: () => void = () => {}

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  dir = mkdtempSync(join(tmpdir(), 'kovo-rsr-5a-'))
  const storage = openPrimedStore(dir)
  storageClose = () => storage.close()
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Closed registration',
    seeds: [APP],
    environment: 'public',
  })
  const ids: string[] = []
  for (const [handle, lifecycle] of [
    ['alice', undefined],
    ['pool-1', 'round_owned_disposable'],
    ['pool-2', 'round_owned_disposable'],
  ] as const) {
    const created = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: 'member',
      tenantRef: handle === 'alice' ? 't-a' : 't-pool',
      privilege: 'member',
      ...(lifecycle === undefined ? {} : { lifecycle }),
      originAllowlist: [APP],
      authKind: 'bearer',
      secret: `vault-token-${handle}-${randomUUID()}`,
      canaryMarkers: [],
    })
    ids.push(created.id)
  }
  // A credential rotation keeps the stored lifecycle (an omitted `lifecycle` patch = keep).
  const pool2 = resolveRunPersonas(storage, projectId, ids).get('pool-2')!
  updateProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    personaId: pool2.id,
    roleLabel: 'member',
    tenantRef: 't-pool',
    privilege: 'member',
    originAllowlist: [APP],
    authKind: 'bearer',
    secret: `vault-token-pool-2-rotated-${randomUUID()}`,
  })
  grant = resolveRunPersonas(storage, projectId, ids)
  for (const p of grant.values()) accountsByToken.set(p.secret, p.handle)
})

after(async () => {
  storageClose()
  rmSync(dir, { recursive: true, force: true })
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

/** One run over the real loopback wire; the transport injects each persona's vault credential (broker custody). */
function harness(runId = `rsr-5a-${randomUUID()}`) {
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: origin,
    onCounter: name => void counters.push(name),
    personas: attestedPersonas(provePersonasOfGrant({ personas: grant })),
    send: async (actor, req, signal) => {
      const vault = grant.get(actor)
      const headers = {
        ...req.headers,
        ...(vault === undefined ? {} : { authorization: `Bearer ${vault.secret}` }),
      }
      const res = await fetch(new URL(req.url, origin), { method: req.method, headers, signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  let seq = 0
  /** Run `body` as round `round` of the proof call `proof` (its `usedPlaintexts`), then tear the round down. */
  const round = async (
    round: 1 | 2,
    proof: Set<string>,
    body: string,
    oracle?: string,
  ): Promise<Record<string, unknown>> => {
    const input = oracle === undefined ? { args: {} } : { args: {}, oracle }
    const opened = openRoundSandbox(
      core,
      ++seq,
      round,
      input,
      proof,
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const { state, vmContext } = opened
    state.clock.arm(60_000, () => {})
    try {
      const { script } = compileProveScript(body, 'rsr-5a.js', false)
      const out = await settleFromRealm(
        vmContext,
        script.runInContext(vmContext) as Promise<string>,
      )
      return JSON.parse(out) as Record<string, unknown>
    } finally {
      state.clock.end()
      for (const fn of state.deferred.splice(0).reverse()) await fn()
      releaseRoundQuiesce(core, state.session)
    }
  }
  return { counters, round, core }
}

/** Who the round's pool user is, what the wire attributed its `/api/me` to, and whether `other` was refused. */
const ROUND_PROBE = (other: string) => `
  const user = kovo.users.disposableUser
  const out = {
    held: user === undefined ? null : user.id,
    roster: kovo.personas.map(p => p.id),
    all: kovo.users.all.map(u => u.id),
    owner: kovo.users.owner && kovo.users.owner.id,
  }
  if (user !== undefined) {
    const me = await user.fetch('/api/me')
    out.meBody = await me.text()
    out.me = JSON.parse(out.meBody).account
  }
  try {
    await kovo.user(${JSON.stringify(other)}).fetch('/api/me')
    out.other = 'sent'
  } catch (e) {
    out.other = 'refused'
  }
  return JSON.stringify(out)
`

describe('RSR P1 #5a: vault custody of the round_owned_disposable lifecycle', () => {
  it('the lifecycle rides an owner-only sidecar, survives rotation and projects onto the pool personas only', () => {
    for (const handle of ['pool-1', 'pool-2']) {
      const p = grant.get(handle)!
      assert.equal(p.lifecycle, 'round_owned_disposable', handle)
      const sidecar = p.secretPath! + PERSONA_LIFECYCLE_SUFFIX
      assert.equal(statSync(sidecar).mode & 0o777, 0o600)
    }
    assert.equal(grant.get('alice')!.lifecycle, 'shared')
    assert.ok(!existsSync(grant.get('alice')!.secretPath! + PERSONA_LIFECYCLE_SUFFIX))
    const projected = provePersonasOfGrant({ personas: grant })
    assert.deepEqual(
      projected.map(p => [p.id, p.lifecycle ?? null]),
      [
        ['alice', null],
        ['pool-1', 'round_owned_disposable'],
        ['pool-2', 'round_owned_disposable'],
      ],
    )
    assert.ok(
      !Object.hasOwn(projected[0]!, 'lifecycle'),
      'a shared projection stays byte-identical',
    )
  })
})

describe('RSR P1 #5a: kovo.users.disposableUser rotates through the vault pool', () => {
  it('R1 holds pool user 1, R2 rotates to pool user 2, a retired user is never re-issued', async () => {
    const h = harness()
    const proof = new Set<string>()
    const from = hits.length
    const r1 = await h.round(1, proof, ROUND_PROBE('pool-2'), 'tenancy_canary')
    assert.equal(r1['held'], 'pool-1')
    assert.equal(r1['me'], 'pool-1', 'the wire attributes the hop to pool user 1')
    assert.deepEqual(r1['roster'], ['alice', 'anonymous'], 'pool users are never roster entries')
    assert.deepEqual(r1['all'], ['alice', 'anonymous'])
    assert.equal(r1['owner'], 'alice')
    assert.equal(r1['other'], 'refused', 'an unheld pool user never reaches the wire')

    const r2 = await h.round(2, proof, ROUND_PROBE('pool-1'), 'tenancy_canary')
    assert.equal(r2['held'], 'pool-2', 'Round 2 rotates to the next pool user')
    assert.equal(r2['me'], 'pool-2')
    assert.equal(r2['other'], 'refused', 'the retired pool user 1 never reaches the wire again')

    const r3 = await h.round(1, new Set(), ROUND_PROBE('pool-1'))
    assert.equal(r3['held'], null, 'an exhausted pool yields undefined, never a retired user')
    assert.equal(r3['other'], 'refused')
    assert.ok(h.counters.includes(DISPOSABLE_VAULT_EMPTY_COUNTER))
    assert.equal(h.counters.filter(c => c === DISPOSABLE_VAULT_RETIRED_COUNTER).length, 2)

    const sent = hits.slice(from)
    assert.deepEqual(
      sent.map(x => `${x.path} ${x.account}`),
      ['/api/me pool-1', '/api/me pool-2'],
      'only the held pool users reached the wire',
    )
    // vaultOnlyWire: the pool credential is the vault's on the wire and never script-visible.
    for (const [round, out] of [
      ['pool-1', r1],
      ['pool-2', r2],
    ] as const) {
      const secret = grant.get(round)!.secret
      assert.ok(
        sent.some(x => x.auth === `Bearer ${secret}`),
        `${round} rode its vault credential`,
      )
      assert.ok(
        !JSON.stringify(out).includes(secret),
        `${round} credential never reaches the script`,
      )
    }
  })

  for (const oracle of ['anti_abuse_parity', 'app_stated_limits', 'xff_ratelimit_bypass']) {
    it(`${oracle}: a 429 never rotates the pool user; Round 2 re-holds Round 1's (FP-2)`, async () => {
      const h = harness()
      const proof = new Set<string>()
      const LIMITED = `
        const user = kovo.users.disposableUser
        const statuses = []
        for (let i = 0; i < 2; i++) statuses.push((await user.fetch('/api/limited')).status)
        return JSON.stringify({ held: user.id, statuses, me: (await (await user.fetch('/api/me')).json()).account })
      `
      limiter.clear()
      const r1 = await h.round(1, proof, LIMITED, oracle)
      assert.equal(r1['held'], 'pool-1')
      assert.deepEqual(r1['statuses'], [200, 429])
      assert.equal(r1['me'], 'pool-1', 'the 429 never rotated the round to another account')

      const r2 = await h.round(2, proof, LIMITED, oracle)
      assert.equal(r2['held'], 'pool-1', 'Round 2 of a rate-limit proof re-holds Round 1 pool user')
      assert.deepEqual(r2['statuses'], [429, 429], 'the limiter keeps counting the same account')
      assert.ok(h.counters.includes(DISPOSABLE_VAULT_PINNED_REUSED_COUNTER))

      // Pinned to its own proof call: another proof's round gets pool user 2, never pool user 1 again.
      const r3 = await h.round(1, new Set(), ROUND_PROBE('pool-1'), oracle)
      assert.equal(r3['held'], 'pool-2')
      assert.equal(r3['other'], 'refused')
    })
  }
})

/** A round that tries to sign in as `persona` (an unheld pool user) through every script-reachable handle. */
const UNHELD_LOGIN = (persona: string) => `
  const out = { held: kovo.users.disposableUser === undefined ? null : kovo.users.disposableUser.id }
  try {
    await kovo.users.anon.loginAs({ id: ${JSON.stringify(persona)} })
    out.loginAs = 'signed_in'
  } catch (e) {
    out.loginAs = e.name + ': ' + e.message
  }
  try {
    kovo.user(${JSON.stringify(persona)})
    out.user = 'resolved'
  } catch (e) {
    out.user = 'refused'
  }
  return JSON.stringify(out)
`

describe('RSR P1-A: a retest host core under the same runId never re-issues a retired pool user', () => {
  it('slots persist across host cores of one run, refuse unheld loginAs and clear only with the run scope', async () => {
    const runId = `rsr-5a-retest-${randomUUID()}`
    const confirm = harness(runId)
    const proof = new Set<string>()
    assert.equal(
      (await confirm.round(1, proof, ROUND_PROBE('pool-2'), 'tenancy_canary'))['held'],
      'pool-1',
    )
    assert.equal(
      (await confirm.round(2, proof, ROUND_PROBE('pool-1'), 'tenancy_canary'))['held'],
      'pool-2',
    )

    // A Gate-6 / replay retest builds a fresh host core under the same runId (`retestProveScript`).
    const from = hits.length
    const retest = harness(runId)
    assert.deepEqual(
      [...retest.core.disposablePool.vaultUsers].map(([id, slot]) => [id, slot.kind]),
      [
        ['pool-1', 'retired'],
        ['pool-2', 'retired'],
      ],
      'the fresh core inherits the run retirements',
    )
    const r1 = await retest.round(1, new Set(), ROUND_PROBE('pool-1'), 'tenancy_canary')
    assert.equal(r1['held'], null, 'a retired (possibly mutated) pool user is never re-issued')
    assert.equal(r1['other'], 'refused')
    assert.ok(retest.counters.includes(DISPOSABLE_VAULT_EMPTY_COUNTER), 'exhaustion is observable')

    const refused = await retest.round(1, new Set(), UNHELD_LOGIN('pool-1'), 'tenancy_canary')
    // Exact refusal: an unheld pool id is no member of this round's `kovo.users`, so the script surface refuses it
    // before the host sign-in (whose own `disposableUserVisible` guard backs it) is ever reached.
    assert.deepEqual(refused, {
      held: null,
      loginAs:
        'ProveSandboxApiMisuseError: user.loginAs takes a kovo.users entry or an external flow { label, steps }. ' +
        "Usage: const fresh = await anon.loginAs(owner) (a kovo.users entry: its vault login) | await anon.loginAs({ label: 'sso', steps: [{ request, capture? }] }) (external flow)",
      user: 'refused',
    })
    assert.deepEqual(
      hits.slice(from).map(x => x.account),
      [],
      'an unheld pool user never signs in: zero wire hops',
    )

    // Another run is isolated; only the run scope's disposal (its lab generation) clears the slots.
    assert.equal((await harness().round(1, new Set(), ROUND_PROBE('pool-2')))['held'], 'pool-1')
    runAllRunDisposers(runId)
    const fresh = await harness(runId).round(1, new Set(), ROUND_PROBE('pool-2'))
    assert.equal(fresh['held'], 'pool-1')
    runAllRunDisposers(runId)
  })
})

/** A proof round that never touches `kovo.users.disposableUser` (it still enumerates `kovo.users`). */
const NO_POOL_READ = `
  const me = await kovo.users.owner.fetch('/api/me')
  return JSON.stringify({ me: (await me.json()).account, keys: Object.keys(kovo.users) })
`

describe('RSR polish: kovo.users.disposableUser allocates lazily on first read', () => {
  it('a proof that never reads it claims 0 pool slots; a reader allocates and retires across R1 -> R2 retests', async () => {
    const runId = `rsr-5a-lazy-${randomUUID()}`
    const h = harness(runId)
    const kinds = () => [...h.core.disposablePool.vaultUsers].map(([id, slot]) => [id, slot.kind])
    for (const round of [1, 2] as const) {
      const out = await h.round(round, new Set(), NO_POOL_READ, 'tenancy_canary')
      assert.equal(out['me'], 'alice')
      assert.ok((out['keys'] as string[]).includes('disposableUser'), 'still an enumerable member')
    }
    assert.deepEqual(kinds(), [
      ['pool-1', 'unused'],
      ['pool-2', 'unused'],
    ])
    assert.deepEqual(
      h.counters.filter(c => c.startsWith('coding_prove.disposable.vault_')),
      [],
      'no allocation, retirement or empty-pool count without a read',
    )

    const proof = new Set<string>()
    assert.equal(
      (await h.round(1, proof, ROUND_PROBE('pool-2'), 'tenancy_canary'))['held'],
      'pool-1',
    )
    assert.deepEqual(kinds(), [
      ['pool-1', 'retired'],
      ['pool-2', 'unused'],
    ])
    const retest = harness(runId)
    const r2 = await retest.round(2, proof, ROUND_PROBE('pool-1'), 'tenancy_canary')
    assert.equal(r2['held'], 'pool-2', 'the retest Round 2 rotates to the next unused pool user')
    assert.equal(r2['other'], 'refused')
    assert.deepEqual(
      [...retest.core.disposablePool.vaultUsers].map(([id, slot]) => [id, slot.kind]),
      [
        ['pool-1', 'retired'],
        ['pool-2', 'retired'],
      ],
    )
    assert.equal(
      [...h.counters, ...retest.counters].filter(c => c === DISPOSABLE_VAULT_RETIRED_COUNTER)
        .length,
      2,
    )
    runAllRunDisposers(runId)
  })
})

const ESCAPE_FLAG = '__kovoDisposableUserEscape'
/** Falsifier: succeeds only where string code generation is allowed (the host realm), never in the proof realm. */
const ESCAPE = `('return (globalThis.${ESCAPE_FLAG} = typeof process)')()`
/** Every host-realm route off the real `kovo.users` (lazy getter, its throws, the slot-map Proxy's misuse errors). */
const ESCAPE_PROBE = `
  const d = Object.getOwnPropertyDescriptor(kovo.users, 'disposableUser')
  const vectors = {
    getCtor: () => d.get.constructor${ESCAPE},
    getCtorCtor: () => d.get.constructor.constructor${ESCAPE},
    getProto: () => Object.getPrototypeOf(d.get).constructor${ESCAPE},
    liftedValue: () => d.get.call({}).constructor.constructor${ESCAPE},
    proxyMiss: () => { try { kovo.users.nobody } catch (e) { return e.constructor.constructor${ESCAPE} } },
    proxyMissProto: () => { try { kovo.users.nobody } catch (e) { return Object.getPrototypeOf(e).constructor.constructor${ESCAPE} } },
    usersCtor: () => kovo.users.constructor.constructor${ESCAPE},
  }
  const out = { realmGet: d.get instanceof Function }
  for (const [k, f] of Object.entries(vectors)) {
    try { f(); out[k] = 'escaped' } catch (e) { out[k] = e.name }
  }
  return JSON.stringify(out)
`

describe('RSR polish: the lazy disposableUser getter never reaches the host realm', () => {
  it('descriptor get, its value, its throws and the slot-map Proxy all stay in the proof realm', async () => {
    delete (globalThis as Record<string, unknown>)[ESCAPE_FLAG]
    const runId = `rsr-5a-escape-${randomUUID()}`
    const out = await harness(runId).round(1, new Set(), ESCAPE_PROBE, 'tenancy_canary')
    assert.deepEqual(out, {
      realmGet: true,
      getCtor: 'EvalError',
      getCtorCtor: 'EvalError',
      getProto: 'EvalError',
      liftedValue: 'EvalError',
      proxyMiss: 'EvalError',
      proxyMissProto: 'EvalError',
      usersCtor: 'EvalError',
    })
    assert.equal(
      (globalThis as Record<string, unknown>)[ESCAPE_FLAG],
      undefined,
      'host process never reached',
    )
    runAllRunDisposers(runId)
  })
})
