/**
 * Direct tests of the pure modules split out of `broker-jar.ts`: jar seeding (`broker-jar-seed.ts`) and the teardown /
 * shared-login checks (`broker-jar-liveness.ts`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createPrincipalLineageRegistry } from '../src/server/boundary/transport/broker-jar-incarnation.ts'
import {
  RUN_SCOPED_PERSONA_JAR,
  resolveJarKey,
} from '../src/server/boundary/transport/broker-jar-key.ts'
import {
  jarTeardownAtSettle,
  ridesSharedLogin,
} from '../src/server/boundary/transport/broker-jar-liveness.ts'
import { newSessionJar } from '../src/server/boundary/transport/broker-jar-policy.ts'
import {
  frozenForkSourceKey,
  isClonedCookie,
  jarSeedKeys,
  seedJarClone,
} from '../src/server/boundary/transport/broker-jar-seed.ts'
import type {
  JarCookieEntry,
  SessionJar,
} from '../src/server/boundary/transport/broker-jar-types.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type { Grant, JarKeyScope } from '../src/server/boundary/transport/broker.ts'
import { sessionScopeKey } from '../src/server/core/auth/principal-binding.ts'

const origin = 'https://app.jar-split.example'
const grant: Grant = {
  origin,
  tier: 1,
  maxRpsPerOrigin: 50,
  canRead: value => value === origin,
  audit: () => {},
}
const registry = createPrincipalLineageRegistry()

function jarFor(scope: JarKeyScope, scopeRevision = 0): SessionJar {
  const persona = scope.persona
  const fields = { session: scope.session ?? persona ?? 'default', persona, scopeRevision }
  return newSessionJar(registry, resolveJarKey(scope), {
    ...fields,
    roundBaseKey: null,
    vaultRefreshedAt: 0,
  })
}

const cookieEntry = (key: string, value: string): JarCookieEntry => ({
  key,
  origin,
  cookie: {
    name: key,
    value,
    scope: { kind: 'host_only', host: new URL(origin).hostname },
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: { kind: 'wire_attested', issued: 'omitted' },
    partition: { kind: 'none' },
    lifetime: { kind: 'session' },
  },
  ...{
    liveSeeded: false,
    setAt: 0,
    heldSince: 0,
    rotatedFromResponse: true,
    vaultWrite: { kind: 'none' },
    writeCount: 1,
  },
})

describe('broker-jar-seed', () => {
  const round = { runId: 'r', assignmentId: 'w', persona: 'p', session: 'explore:1' }

  it('seeds a round from the persona baseline, and control / probe from the setup jar alone', () => {
    assert.deepEqual(jarSeedKeys(round, grant, 'base'), ['base'])
    assert.deepEqual(jarSeedKeys({ ...round, session: undefined }, grant, 'base'), [null])
    assert.deepEqual(jarSeedKeys({ ...round, sessionGroupRole: 'setup' }, grant, 'base'), [null])
    const setupKey = resolveJarKey({ ...round, sessionGroupRole: 'setup' }).jarKey
    for (const sessionGroupRole of ['control', 'probe'])
      assert.deepEqual(jarSeedKeys({ ...round, sessionGroupRole }, grant, 'base'), [setupKey])
  })

  it('seeds a round fork from its parent round jar, then the baseline', () => {
    const fork = {
      ...round,
      session: 'fork',
      sessionGroupRole: 'probe',
      forkFromRound: 'explore:1',
    }
    assert.deepEqual(jarSeedKeys(fork, grant, 'base'), [resolveJarKey(round).jarKey, 'base'])
  })

  it('seeds a frozen jar from its sibling round jar, then the baseline', () => {
    const jarId = 'a1'.repeat(14)
    const frozen = { ...round, session: sessionScopeKey({ kind: 'frozen_jar', jarId }) }
    const session = sessionScopeKey({ kind: 'round_jar', jarId })
    const siblingKey = resolveJarKey({ ...round, session }).jarKey
    assert.deepEqual(jarSeedKeys(frozen, grant, 'base'), [siblingKey, 'base'])
    assert.deepEqual(jarSeedKeys(frozen, grant, null), [siblingKey, null])
    // A verification group's jar still clones its setup jar alone.
    const setupKey = resolveJarKey({ ...frozen, sessionGroupRole: 'setup' }).jarKey
    assert.deepEqual(jarSeedKeys({ ...frozen, sessionGroupRole: 'control' }, grant, 'base'), [
      setupKey,
    ])
  })

  it('names a frozen fork source only for a hop on its own frozen_jar session', () => {
    assert.equal(frozenForkSourceKey(round, grant), null)
    const frozen = { ...round, session: 'frz-1', frozenForkFromJarId: 'explore:1' }
    assert.equal(frozenForkSourceKey(frozen, grant), resolveJarKey(round).jarKey)
    for (const bad of [
      { ...frozen, session: 'explore:2' },
      { ...frozen, frozenForkFromJarId: 'frz-1' },
    ])
      assert.throws(
        () => frozenForkSourceKey(bad, grant),
        (e: unknown) => e instanceof BrokerDenied && e.reasonCode === 'exchange_hop_refused',
      )
  })

  it('clones cookies, cleared slots, the newest token and re-keyed counted secret slots, never writing the source', () => {
    const source = jarFor({ runId: 'r', persona: 'p' })
    const csrfKey = `${origin}\0token`
    source.cookies.set('sid', cookieEntry('sid', 'canary-sid'))
    source.cleared.set('old', {
      slot: { name: 'old', domain: 'app.jar-split.example', path: '/' },
      vaultWrite: { kind: 'none' },
    })
    assert.ok(source.csrfWorkers)
    for (const [worker, generation] of [
      ['w1', 1],
      ['w2', 2],
    ] as const) {
      const token = {
        value: `canary-${worker}`,
        sourceKind: 'meta',
        updatedAt: 0,
        generation,
      } as const
      source.csrfWorkers.set(worker, new Map([[csrfKey, token]]))
      source.secretSlots.set(`csrf:${worker}\0${csrfKey}`, token.value)
    }
    source.secretSlots.set('cookie:sid', 'canary-sid')
    const slotsBefore = [...source.secretSlots]
    const refs = new Map(
      ['canary-sid', 'canary-w1', 'canary-w2'].map(v => [v, { jarRefs: 1 }] as const),
    )
    const into = jarFor({ runId: 'r', persona: 'p', session: 'explore:1' })
    const lineageBefore = into.lineage.value
    seedJarClone(registry, source, into, refs)

    const copy = into.cookies.get('sid')
    const original = source.cookies.get('sid')
    assert.ok(copy && original)
    assert.notEqual(copy, original)
    assert.equal(copy.cookie.value, 'canary-sid')
    assert.deepEqual([copy.liveSeeded, original.liveSeeded], [true, false])
    assert.deepEqual([isClonedCookie(copy), isClonedCookie(original)], [true, false])
    assert.deepEqual([...into.cleared], [...source.cleared])
    assert.equal(into.csrfTokens.get(csrfKey)?.value, 'canary-w2')
    assert.deepEqual(
      [...into.secretSlots],
      [
        ['cookie:sid', 'canary-sid'],
        [`csrf:${csrfKey}`, 'canary-w2'],
      ],
    )
    assert.deepEqual(
      [...refs.values()].map(r => r.jarRefs),
      [2, 1, 2],
    )
    assert.ok(into.lineage.value > lineageBefore)
    assert.deepEqual([...source.secretSlots], slotsBefore)
  })

  it('never marks a cookie cloned out of a lab-fork jar as live-seeded', () => {
    const source = jarFor(round)
    source.assignmentKey = `${source.assignmentKey}\0fork:f1`
    source.cookies.set('sid', cookieEntry('sid', 'canary-sid'))
    const into = jarFor({ ...round, session: 'explore:2' })
    seedJarClone(registry, source, into, undefined)
    assert.equal(into.cookies.get('sid')?.liveSeeded, false)
  })
})

describe('broker-jar-liveness', () => {
  it('reports a teardown cause, or a scope revision below the floor', () => {
    const jar = jarFor({ runId: 'r', persona: 'p' }, 3)
    assert.equal(jarTeardownAtSettle(jar, 3), null)
    assert.equal(jarTeardownAtSettle(jar, 4), 'scope_revoked')
    jar.lifecycle = { kind: 'torn_down', cause: 'run_purged' }
    assert.equal(jarTeardownAtSettle(jar, 4), 'run_purged')
  })

  it('pairs baseline and round jars with the shared login, never isolated, fork or frozen ones', () => {
    const scope = { runId: 'r', assignmentId: 'w', persona: 'p' }
    const baseline = jarFor(scope)
    assert.equal(baseline.assignmentKey, `r\0${RUN_SCOPED_PERSONA_JAR}`)
    assert.equal(ridesSharedLogin(baseline), true)
    assert.equal(ridesSharedLogin(jarFor({ ...scope, session: 'frz-1' })), true)
    assert.equal(ridesSharedLogin(jarFor({ ...scope, session: 'second-login' })), false)
    assert.equal(ridesSharedLogin(jarFor({ ...scope, sessionGroupRole: 'control' })), false)
    const frozen = { ...scope, session: 'frz-1', frozenForkFromJarId: 'explore:1' }
    assert.equal(ridesSharedLogin(jarFor(frozen)), false)
    const forked = jarFor({ ...scope, session: 'frz-1' })
    forked.assignmentKey = `${forked.assignmentKey}\0fork:f1`
    assert.equal(ridesSharedLogin(forked), false)
  })
})
