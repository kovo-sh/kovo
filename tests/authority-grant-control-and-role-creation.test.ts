/**
 * Rung-1 (<5s, $0, 127.0.0.1 only): two role writes that explain no probe keep the lead reviewable, beside the ones that do.
 * A real role store over the real broker, prove host and kernel, each capsule read back as the review reads it.
 *
 *   TP     the admin's own legitimate write, sent as the control of a probe of the same role route; an empty role made in
 *          the setup that nobody was given;
 *   CLEAN  a role write cited as the control of a probe of something else; a role or permission write in the setup that grants
 *          something, or a made role that a later write hands out.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string, tenant: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant, role, token: `tok-${handle}-role-making-71c4` },
})
const PERSONAS = [
  persona('root_admin', 'branch-a', 'admin'),
  persona('owner_b', 'branch-b', 'member'),
  persona('member_a', 'branch-a', 'member'),
]

/** An app that never checks who calls it. */
const startOpenApp = (t: TestContext): Promise<string> => {
  const notes = new Map<string, string>()
  return startJsonFixture(t, PERSONAS, ({ actor, method, url, json }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const [, , kind, id] = url.pathname.split('/')
    if (kind === 'roles' || kind === 'permissions')
      return method === 'POST' && id === undefined
        ? [201, { id: 812 }]
        : [200, { resourceId: Number(id), ...json }]
    if (method === 'POST') {
      const made = `cl_${notes.size + 1}Qx7Lm4Hz`
      notes.set(made, String(json['note']))
      return [201, { id: made }]
    }
    const note = notes.get(id ?? '')
    return note === undefined ? [404, { error: 'not_found' }] : [200, { id, note }]
  })
}

async function capsule(
  t: TestContext,
  round: { oracle: string; mode: string; script: string },
): Promise<KernelInputSnapshotV1> {
  const origin = await startOpenApp(t)
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const outcome = await kis.prove(host, round as Parameters<typeof kis.prove>[1])
  const snapshot = kis.rows.map(kis.read).findLast(s => s !== null)
  assert.ok(snapshot, JSON.stringify(outcome))
  return snapshot
}

const send = (path: string, method: string, json: unknown): string =>
  `await kovo.user('root_admin').fetch('${path}', { method: '${method}', json: ${JSON.stringify(json)} })`

/** A cross-tenant read whose setup runs `setup` before the owner's anchor. */
const readRound = (t: TestContext, setup: string): Promise<KernelInputSnapshotV1> =>
  capsule(t, {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary')
      const made = await kovo.setup(async () => {
        ${setup}
        return kovo.user('owner_b').fetch('/api/clients', { method: 'POST', json: { note: canary } })
      })
      const { id } = await made.json()
      await kovo.control(() => kovo.user('owner_b').fetch('/api/clients/' + id))
      await kovo.probe(() => kovo.user('member_a').fetch('/api/clients/' + id))
    `,
  })

/** Every exchange on one attested fork, as the broker rows place them. */
const placed = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => ({ ...f, stateUniverse: { kind: 'fork', forkId: 'fork-a' } as const })),
})
const codeOf = (s: KernelInputSnapshotV1): string | null =>
  statePollutionOf(placed(s), {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: () => undefined },
  })?.code ?? null
const sentBy = (s: KernelInputSnapshotV1, who: string, method: string): KisFact => {
  const fact = s.facts.find(f => f.actorPersona === who && f.method === method)
  assert.ok(fact, `${who} ${method}`)
  return fact
}

describe('a role write as the control of a round', () => {
  const PERMISSIONS = { permissions: { READ_CLIENT: true } }

  test('TP: the admin’s legitimate write is no grant to the probe that replays it', async t => {
    const write = (who: string): string =>
      `kovo.user('${who}').fetch('/api/roles/3/permissions', { method: 'PUT', json: ${JSON.stringify(PERMISSIONS)} })`
    const s = await capsule(t, {
      oracle: 'intra_tenant_rbac',
      mode: 'bfla',
      script: `
        await kovo.control(() => ${write('root_admin')})
        await kovo.probe(() => ${write('member_a')})
      `,
    })
    const [control, probe] = [sentBy(s, 'root_admin', 'PUT'), sentBy(s, 'member_a', 'PUT')]
    assert.equal(s.claims.probe, probe.exchangeId)
    for (const claims of [
      { ...s.claims, privilegedControl: control.exchangeId, controls: [] },
      { ...s.claims, privilegedControl: null, controls: [control.exchangeId] },
    ])
      assert.equal(codeOf({ ...s, claims }), null)
    // The same write as a plain step of the round is a grant like any other.
    const uncited = { ...s.claims, privilegedControl: null, controls: [] }
    assert.equal(codeOf({ ...s, claims: uncited }), SEALED_GRANT_BEFORE_PROBE)
  })

  test('CLEAN: a role write cited as a control of another operation still explains the probe', async t => {
    const s = await readRound(t, send('/api/roles/3/permissions', 'PUT', PERMISSIONS))
    const { exchangeId } = sentBy(s, 'root_admin', 'PUT')
    const claims = { ...s.claims, controls: [...new Set([...s.claims.controls, exchangeId])] }
    assert.equal(codeOf({ ...s, claims }), SEALED_GRANT_BEFORE_PROBE)
  })
})

describe('a role made in the setup of a round', () => {
  /** The round with its role write sent to `path` with `body`, and the admin's other write (after it) with `later`. */
  const edited = (
    s: KernelInputSnapshotV1,
    path: string,
    body: unknown,
    later: unknown = { note: 'x' },
  ): KernelInputSnapshotV1 => ({
    ...s,
    facts: s.facts.map(f => {
      if (f.actorPersona !== 'root_admin') return f
      if (f.path !== '/api/roles') return { ...f, requestBody: JSON.stringify(later) }
      return { ...f, path, requestBody: JSON.stringify(body) }
    }),
  })

  test('only an empty role nobody was given helped nobody', async t => {
    const setup = `${send('/api/roles', 'POST', {})}; ${send('/api/clients', 'POST', { note: 'x' })}`
    const s = await readRound(t, setup)
    assert.equal(codeOf(s), null, 'TP: as sealed')
    assert.equal(codeOf(edited(s, '/api/roles', { name: 'Auditor' })), null, 'TP: a named role')
    const granting: readonly Parameters<typeof edited>[] = [
      [s, '/api/permissions', { role: 3, action: 'read' }],
      [s, '/api/permissions', { subject: 'members', action: 'read' }],
      [s, '/api/roles', { name: 'Auditor', default: true }],
      [s, '/api/roles', { members: ['bob'] }],
      [s, '/api/roles/3/permissions', { name: 'READ_CLIENT' }],
      [s, '/api/users/bob/roles', { name: 'Auditor' }],
      [s, '/api/roles', { name: 'Auditor' }, { assigned: 812 }],
      [s, '/api/roles', { name: 'Auditor' }, { note: 'auditor' }],
    ]
    for (const round of granting)
      assert.equal(
        codeOf(edited(...round)),
        SEALED_GRANT_BEFORE_PROBE,
        `CLEAN: ${JSON.stringify(round.slice(1))}`,
      )
  })
})
