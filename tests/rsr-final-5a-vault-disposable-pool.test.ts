/**
 * The vault pool behind `kovo.users.disposableUser` is gone: `kovo.users.disposable()` is the one disposable account.
 *  - An account an operator stored for that pool (`lifecycle: 'round_owned_disposable'`, v1 and v2 sidecars) still resolves,
 *    as a `shared` persona that recon takes last, can be edited, and is a plain roster user of every round.
 *  - No member of `kovo.users`, and no error its guard throws, leads a script out of the proof realm.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import { createPersona, updatePersona } from '../src/domain.ts'
import { PERSONA_LIFECYCLE_SUFFIX } from '../src/server/boundary/custody/persona-lifecycle-sidecar.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import {
  compileProveScript,
  PROOF_ROUND_IO,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleFromRealm } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { attestedPersonas, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const APP = 'https://app-a.example'

/** A stored account whose sidecar is the one an older version wrote for its pool. */
function pooledAccount(t: TestContext, sidecar: object) {
  const { store, projectId } = realRunStore(fn => t.after(fn), { project: { seeds: [APP] } })
  const account = {
    ...{ projectId, roleLabel: 'member', originAllowlist: [APP], authKind: 'bearer' as const },
  }
  const { id } = createProjectPersona(
    store,
    createPersona.parse({
      ...{ ...account, requestId: randomUUID(), handle: 'pool-1', custody: 'prove_lane' },
      ...{ secret: 'vault-token-pool-1', canaryMarkers: [] },
    }),
  )
  const grant = () => resolveRunPersonas(store, projectId, [id])
  const sidecarPath = () => grant().get('pool-1')!.secretPath! + PERSONA_LIFECYCLE_SUFFIX
  writeFileSync(sidecarPath(), JSON.stringify(sidecar), { mode: 0o600 })
  const edit = (secret: string) =>
    updateProjectPersona(
      store,
      updatePersona.parse({ ...account, requestId: randomUUID(), personaId: id, secret }),
    )
  return { grant, sidecarPath, edit }
}

/** What `body` returns in one proof round over `personas`. */
async function inRound(
  personas: Parameters<typeof attestedPersonas>[0],
  body: string,
): Promise<unknown> {
  const core = testProveHostCore({ personas: attestedPersonas(personas) })
  const { state, vmContext } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(60_000, () => {})
  try {
    const { script } = compileProveScript(body, 'pool.js', false)
    const out = script.runInContext(vmContext) as Promise<string>
    return JSON.parse(await settleFromRealm(vmContext, out))
  } finally {
    state.clock.end()
    for (const fn of state.deferred.splice(0).reverse()) await fn()
    releaseRoundQuiesce(core, state.session)
  }
}

describe('an account stored for the retired pool', () => {
  for (const sidecar of [
    { v: 1, lifecycle: 'round_owned_disposable' },
    { v: 2, lifecycle: 'round_owned_disposable', custody: 'round_disposable_pool' },
  ])
    it(`v${sidecar.v}: resolves, is a roster user of a round, and an edit stores today's record`, async t => {
      const { grant, sidecarPath, edit } = pooledAccount(t, sidecar)
      const record = { lifecycle: 'shared', custody: 'round_disposable_pool' }
      const stored = grant().get('pool-1')!
      assert.deepEqual({ lifecycle: stored.lifecycle, custody: stored.custody }, record)
      const out = await inRound(
        provePersonasOfGrant({ personas: grant() }),
        `return JSON.stringify({ all: kovo.users.all.map(u => u.id), members: Object.keys(kovo.users) })`,
      )
      assert.deepEqual(out, {
        all: ['pool-1', 'anonymous'],
        members: ['owner', 'outsider', 'peer', 'admin', 'anon', 'all', 'disposable'],
      })
      edit('vault-token-pool-1-rotated')
      assert.deepEqual(JSON.parse(readFileSync(sidecarPath(), 'utf8')), { v: 2, ...record })
    })
})

const ESCAPE_FLAG = '__kovoUsersEscape'
/** Falsifier: succeeds only where string code generation is allowed (the host realm), never in the proof realm. */
const ESCAPE = `('return (globalThis.${ESCAPE_FLAG} = typeof process)')()`
/** Every host-realm route off the real `kovo.users` (its lease call, the slot-map Proxy's misuse errors). */
const ESCAPE_PROBE = `
  const d = Object.getOwnPropertyDescriptor(kovo.users, 'disposable')
  const vectors = {
    callCtor: () => d.value.constructor${ESCAPE},
    callCtorCtor: () => d.value.constructor.constructor${ESCAPE},
    callProto: () => Object.getPrototypeOf(d.value).constructor${ESCAPE},
    leasedValue: () => d.value.call({}).constructor.constructor${ESCAPE},
    proxyMiss: () => { try { kovo.users.nobody } catch (e) { return e.constructor.constructor${ESCAPE} } },
    proxyMissProto: () => { try { kovo.users.nobody } catch (e) { return Object.getPrototypeOf(e).constructor.constructor${ESCAPE} } },
    usersCtor: () => kovo.users.constructor.constructor${ESCAPE},
  }
  const out = {}
  for (const [k, f] of Object.entries(vectors)) {
    try { f(); out[k] = 'escaped' } catch (e) { out[k] = e.name }
  }
  return JSON.stringify(out)
`

it('kovo.users, its account and its errors all stay in the proof realm', async () => {
  delete (globalThis as Record<string, unknown>)[ESCAPE_FLAG]
  const alice = { id: 'alice', tenant: 't-a', role: 'member', authenticated: true }
  const out = await inRound([{ ...alice, routingHeaders: {} }], ESCAPE_PROBE)
  assert.deepEqual(out, {
    callCtor: 'EvalError',
    callCtorCtor: 'EvalError',
    callProto: 'EvalError',
    leasedValue: 'EvalError',
    proxyMiss: 'EvalError',
    proxyMissProto: 'EvalError',
    usersCtor: 'EvalError',
  })
  assert.equal(
    (globalThis as Record<string, unknown>)[ESCAPE_FLAG],
    undefined,
    'host never reached',
  )
})
