/**
 * What a rejected round keeps of an account takeover the host attested, and whose tenants it counts.
 *  - The takeover goes into the round's host-gap capsule and comes back from the store unchanged; the open policy keeps its
 *    `policy_effect_sealed` standing. The clean twin, whose app stores nothing, seals neither.
 *  - The account a `kovo.jar()` signed in as has no tenant on record. Its side hops do not hide that one tenant acted; as
 *    the prober or the owner it keeps the cross-tenant candidates admitted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import {
  isJarAccountPersona,
  jarAccountPersonaOf,
} from '../src/server/verify/coding-prove/prove-auth-jar-account.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_CLAIM_FACTS,
  NO_CROSS_SITE_SURFACE,
  SILENT_HOST_SENSORS,
  sealedRoundFactsOf,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  captureKernelDirectSnapshot,
  parseHostGapCapsule,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type { SealedJarTakeoverFact } from '../src/server/verify/replay/kis-takeover-db-codecs.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

const idOf = (who: Who): string => `usr_${who}_41c7`

/** Any member may set any password; `isStored: false` answers the same and stores nothing. */
async function serveAccounts(isStored: boolean): Promise<AppCopy> {
  const passwords = new Map([
    [idOf('olga'), 'Old-pass-olga-1!'],
    [idOf('mia'), 'Old-pass-mia-1!'],
  ])
  const sessions = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void =>
        void res
          .writeHead(status, { 'content-type': 'application/json', ...headers })
          .end(JSON.stringify(body))
      const sent = (raw === '' ? {} : JSON.parse(raw)) as { user?: string; password?: string }
      if (req.url === '/api/login') {
        const user = sent.user ?? ''
        if (sent.password === undefined || passwords.get(user) !== sent.password)
          return send(401, { error: 'invalid_credentials' })
        const sid = randomUUID()
        sessions.set(sid, user)
        return send(200, { ok: true }, { 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
      }
      const member = USERS.get(req.headers.authorization ?? '')
      const sid = /sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      const id = member === undefined ? sessions.get(sid) : idOf(member)
      if (id === undefined) return send(401, { error: 'unauthenticated' })
      if (req.url === '/api/me') return send(200, { user: { id } })
      const target = req.url?.split('/')[3] ?? ''
      if (req.method !== 'PUT' || !passwords.has(target)) return send(404, { error: 'not_found' })
      if (isStored) passwords.set(target, String(sent.password))
      return send(200, { ok: true })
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

const proveTakeover = (isStored: boolean) =>
  proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    serve: () => serveAccounts(isStored),
    script: `
const target = '${idOf('olga')}'
const login = password => kovo.jar().fetch('/api/login', { method: 'POST', json: { user: target, password } })
await kovo.user('olga').fetch('/api/me')
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
await login(pw.value)
await kovo.probe(() => kovo.user('mia').fetch('/api/users/' + target, { method: 'PUT', json: { password: pw.value } }))
await login(pw.value)
`,
  })

const recordOf = (s: KernelInputSnapshotV1) =>
  JSON.parse(JSON.stringify(s)) as Record<string, unknown>

useAuthzLoopbackHost()

describe('the host-gap capsule of a rejected takeover round', () => {
  it('vulnerable twin: holds the attested takeover, and the round keeps its sealed policy effect', async () => {
    const { out, rows, why } = await proveTakeover(true)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.deepEqual(
      out.rejectionFacts?.witness,
      {
        ...{ kind: 'typed_fact', citation: null },
        fact: {
          ...{ kind: 'policy_effect_sealed', effect: 'credential_takeover' },
          sealedClaims: ['access_control'],
          tier1Reach: null,
        },
      },
      why,
    )
    const gaps = rows.map(r => r.snapshot).filter(s => s.custody === 'host_gap')
    assert.ok(gaps.length > 0, why)
    for (const gap of gaps) {
      assert.equal(gap.jarTakeovers?.length, 1, why)
      assert.equal(gap.jarTakeovers[0]!.targetPersona, 'olga')
      assert.equal(gap.jarTakeovers[0]!.probeExchangeId, gap.claims.probe)
      assert.deepEqual(parseHostGapCapsule(recordOf(gap)), recordOf(gap))
    }
  })

  it('clean twin: a write that stored nothing seals no takeover and no policy effect', async () => {
    const { out, rows, why } = await proveTakeover(false)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    // The served write leaves its policy open, but the host witnessed no effect of it.
    const facts = JSON.stringify(out.rejectionFacts ?? null)
    assert.doesNotMatch(facts, /policy_effect_sealed|"wireEffectSealed":true/, why)
    assert.ok(rows.length > 0, 'the rejected round still left a capsule')
    assert.ok(rows.every(r => !Object.hasOwn(r.snapshot, 'jarTakeovers')))
  })
})

const TAKEOVER: SealedJarTakeoverFact = {
  ...{ probeExchangeId: 'write', targetPersona: 'olga' },
  ...{ ownerMeExchangeId: 'owner_me', actorMeExchangeId: 'actor_me' },
  ...{ preLoginDeniedExchangeId: 'pre_login', postLoginExchangeId: 'post_login' },
  ...{ enrolledMeExchangeId: 'enrolled_me', unauthWriteDeniedExchangeId: 'anon_write' },
  ...{ authMechanism: 'cookie', incumbencyKind: 'incumbent_revoked' },
}
const ARMS = Object.entries(TAKEOVER).flatMap(([k, v]) => (k.endsWith('ExchangeId') ? [v] : []))

describe('parseHostGapCapsule', () => {
  const round = {
    ...{ oracle: 'intra_tenant_rbac', reasonCode: 'effect_policy_open', reason: 'open' },
    missingFact: null,
    facts: ARMS.map((exchangeId, i) => ({
      ...{ exchangeId, seq: i + 1, method: 'POST', path: `/api/${exchangeId}`, status: 200 },
    })) as unknown as Parameters<typeof captureHostGapSnapshot>[0]['facts'],
    claims: { probe: 'write', anonControls: ['anon_write'], controls: [], transcript: null },
    canaries: [],
  }
  const captures = [
    captureHostGapSnapshot,
    captureKernelDirectSnapshot,
    captureKernelCapsuleLostSnapshot,
  ]

  for (const capture of captures)
    it(`${capture.name}: reads back the capsule it wrote, with and without a takeover`, () => {
      const held = recordOf(capture(round, { jarTakeovers: [TAKEOVER] }))
      assert.deepEqual(parseHostGapCapsule(held), held)
      assert.deepEqual(parseHostGapCapsule(held)?.jarTakeovers, [TAKEOVER])
      const bare = recordOf(capture(round))
      assert.deepEqual(parseHostGapCapsule(bare), bare)
      assert.equal(Object.hasOwn(bare, 'jarTakeovers'), false)
    })

  it('refuses a takeover it would not have written', () => {
    const held = recordOf(captureHostGapSnapshot(round, { jarTakeovers: [TAKEOVER] }))
    for (const jarTakeovers of [[], [{ ...TAKEOVER, extra: 1 }], [TAKEOVER, TAKEOVER]])
      assert.equal(parseHostGapCapsule({ ...held, jarTakeovers }), null)
  })
})

describe('the tenants of a round beside a signed-in jar', () => {
  const JAR = jarAccountPersonaOf('round-1:auth-jar:jar-1')
  const SIGN_IN = 'auth-handshake:partner'
  const PERSONAS = new Map(
    ['olga', 'mia', 'noor', JAR, SIGN_IN].map(id => [id, { authenticated: true }]),
  )
  const TENANTS: Readonly<Record<string, string>> = { olga: 'org-a', mia: 'org-a', noor: 'org-b' }
  const ex = (
    actorPersona: string,
    more: Partial<RecordedProveExchange> = {},
  ): RecordedProveExchange =>
    ({
      ...{ exchangeId: `${actorPersona}-${more.roleTag ?? 'side'}`, method: 'GET', actorPersona },
      ...{ actorTenant: TENANTS[actorPersona] ?? null, actorRole: null, usedHandles: [], ...more },
    }) as unknown as RecordedProveExchange
  const probeBy = (who: string) => ex(who, { roleTag: 'probe' })
  const tenancyOf = (...exchanges: readonly RecordedProveExchange[]) =>
    sealedRoundFactsOf(
      {
        ...{ mints: new Map([['v0', { kind: 'victimCanary' }]]), exchanges },
        ...{ oobMints: [], browserExecNonces: [], webauthnMints: [], settleSeries: [] },
        proveCalls: [],
      },
      ...([PERSONAS, [], NON_AUTHZ_PREMISE_MINTS, NO_CROSS_SITE_SURFACE] as const),
      ...([NO_CLAIM_FACTS, SILENT_HOST_SENSORS] as const),
    ).tenancy

  it('names a jar account by its own id, never a `user.loginAs` one', () => {
    assert.equal(isJarAccountPersona(JAR), true)
    for (const id of [SIGN_IN, 'olga', 'anonymous', 'kovo.jar:x'])
      assert.equal(isJarAccountPersona(id), false)
  })

  it('a side hop of the jar changes neither a one-tenant nor a cross-tenant round', () => {
    assert.equal(tenancyOf(ex('olga'), probeBy('mia'), ex(JAR)), 'single')
    assert.equal(tenancyOf(ex('olga'), probeBy('noor'), ex(JAR)), 'cross')
  })

  it('a jar account that probes, owns the object or planted the canary leaves the tenants unknown', () => {
    assert.equal(tenancyOf(ex('olga'), probeBy(JAR)), 'unknown')
    assert.equal(tenancyOf(ex(JAR, { roleTag: 'victimSetup' }), probeBy('mia')), 'unknown')
    assert.equal(tenancyOf(ex(JAR, { usedHandles: ['v0'] }), probeBy('mia')), 'unknown')
  })

  it('a jar alone, or another account with no named tenant, is still unknown', () => {
    assert.equal(tenancyOf(ex(JAR)), 'unknown')
    assert.equal(tenancyOf(ex('olga'), probeBy('mia'), ex(SIGN_IN)), 'unknown')
  })
})
