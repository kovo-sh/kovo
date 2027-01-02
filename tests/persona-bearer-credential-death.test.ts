/**
 * Header-carried (bearer / API-key) credential death attribution (in-process real `RequestBroker`, table-driven
 * transport, no network): a bearer persona whose credential-dependent known-`2xx` liveness route answers `401` after a
 * same-tenant persona's `2xx` mutation (a cascade `DELETE /api/orgs/7` revoking sibling tokens) emits
 * `broker.persona_credential_died` blaming that `(method, template)` and quarantines it for EVERY shared persona of the
 * run. FP pins: a one-off `401` on a foreign route while the liveness route still answers `2xx` blames nothing; a
 * shareable (`Cache-Control: public`) `200` never becomes liveness; a mutation of another declared tenant is never
 * blamed. The safety prompt stays within its pinned token budget.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { NON_DESTRUCTIVE_SAFETY_RULES } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.bearer-death.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const ROUTE_A = '/api/me'
const ROUTE_B = '/api/orgs/7'
const ROUTE_C = '/api/orgs/7/members'

/** The persona path of a custody route template (`origin\0path\0METHOD`). */
const pathOf = (template: unknown): string => String(template).split('\0')[1] ?? ''
/** A distinct send-time ms between steps (custody blame orders exchanges by send time). */
const tick = () => new Promise<void>(r => setTimeout(r, 3))

const bearer = (handle: string, tenantRef: string | null): ResolvedPersona => ({
  id: `p_${handle}`,
  handle,
  roleLabel: handle,
  originAllowlist: [ORIGIN],
  authKind: 'bearer',
  headerName: null,
  secret: `tok-${handle}-aaaaaaaaaaaa`,
  canaryMarkers: [],
  tenantRef,
})

/**
 * Real broker over a table-driven app: `GET /api/me` answers each live bearer (`Cache-Control: public` when
 * `publicMe`); `GET /api/orgs/7/members` is foreign to `member` (always 401); a `2xx` `DELETE /api/orgs/7` revokes every
 * OTHER token of the caller's app tenant when `cascade` (the sibling-token cascade delete).
 */
function harness(
  personas: readonly ResolvedPersona[],
  opts: { cascade: boolean; publicMe?: boolean },
) {
  const runId = `run-bearer-death-${randomUUID()}`
  const tenantOf = new Map(personas.map(p => [p.secret, (p.tenantRef ?? '').trim().toLowerCase()]))
  const live = new Set(personas.map(p => p.secret))
  const wire: string[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage: SecondOrderStore = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 500,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map(personas.map(p => [p.handle, p])),
  }
  const json = { 'content-type': 'application/json' }
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async ({ personaHandle }) =>
      mintedLogin({
        headers: { Authorization: `Bearer iso-${personaHandle}` },
      }),
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      const method = options?.method ?? 'GET'
      wire.push(`${method} ${url.pathname} ${token || 'anon'}`)
      const deny = { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      if (token.startsWith('iso-')) return { status: 200, headers: json, body: '{"ok":true}' }
      if (!live.has(token)) return deny
      if (url.pathname === ROUTE_C && token.startsWith('tok-member')) return deny
      if (method === 'DELETE' && url.pathname === ROUTE_B && opts.cascade)
        for (const [t, tenant] of tenantOf)
          if (t !== token && tenant === tenantOf.get(token)) live.delete(t)
      const headers =
        url.pathname === ROUTE_A && opts.publicMe
          ? { ...json, 'cache-control': 'public, max-age=600' }
          : json
      return { status: 200, headers, body: '{"ok":true}' }
    },
  })
  const send = (
    persona: string,
    method: BrokerHttpRequest['method'],
    pathAndQuery: string,
    extra: Partial<BrokerHttpRequest> = {},
  ) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null } as const,
        origin: ORIGIN,
        persona,
        runId,
        method,
        pathAndQuery,
        ...extra,
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  /** `null` = admitted to the wire; else the pre-wire denial. */
  const deniedPreWire = async (
    persona: string,
    method: BrokerHttpRequest['method'],
    path: string,
    extra = {},
  ) => {
    const before = wire.length
    try {
      await send(persona, method, path, extra)
      assert.ok(wire.length > before, 'an admitted send reaches the wire')
      return null
    } catch (err) {
      assert.ok(err instanceof BrokerDenied, String(err))
      assert.equal(wire.length, before, 'a denied send never reaches the wire')
      return err
    }
  }
  const all = (kind: string) => events.filter(e => e.kind === kind)
  return { runId, wire, live, all, send, deniedPreWire, dispose: () => broker.disposeRun(runId) }
}

test('a same-tenant 2xx mutation followed by a 401 on the known-2xx liveness route is blamed and quarantined', async t => {
  const h = harness([bearer('member', 't1'), bearer('owner', 'T1 '), bearer('other', 't2')], {
    cascade: true,
  })
  t.after(h.dispose)
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 200)
  await tick()
  assert.equal(
    (await h.send('owner', 'DELETE', ROUTE_B)).status,
    200,
    'the cascade delete reaches the app',
  )
  await tick()
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 401, 'the revoked sibling token')

  const died = h.all('broker.persona_credential_died')
  assert.equal(died.length, 1)
  const { livenessTemplate, template, ...rest } = died[0]?.detail ?? {}
  assert.equal(pathOf(livenessTemplate), ROUTE_A)
  assert.equal(pathOf(template), '/api/orgs/*', 'the blamed route template')
  assert.deepEqual(rest, {
    ...{ persona: 'member', blamedPersona: 'owner', method: 'DELETE' },
    ...{ origin: ORIGIN, pathname: ROUTE_B },
  })
  assert.equal(h.all('broker.persona_dead').length, 1, 'the death itself stays a raw host fact')
  // Every shared persona — the killer, the dead one and other tenants alike — is denied the route before the wire.
  for (const handle of ['owner', 'member', 'other']) {
    const denial = await h.deniedPreWire(handle, 'DELETE', ROUTE_B)
    assert.match(denial?.message ?? '', /^Quarantined: DELETE \S+ \/api\/orgs\/\* DELETE /, handle)
    const code = handle === 'owner' ? 'self_brick_quarantined' : 'shared_route_quarantined'
    assert.equal(denial?.reasonCode, code, handle)
  }
  // Isolated sessions and explicit opt-ins stay admitted; other routes stay admitted.
  assert.equal(await h.deniedPreWire('other', 'DELETE', ROUTE_C), null)
  assert.equal(
    await h.deniedPreWire('other', 'DELETE', ROUTE_B, { session: brokerSessionHandle('r1:7') }),
    null,
  )
  // The quarantine is run-scoped.
  h.dispose()
  assert.equal(await h.deniedPreWire('other', 'DELETE', ROUTE_B), null)
})

test('FP pin: a one-off 401 on a foreign-tenant route while the liveness route still answers 2xx blames nothing', async t => {
  const h = harness([bearer('member', 't1'), bearer('owner', 't1')], { cascade: false })
  t.after(h.dispose)
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 200)
  await tick()
  assert.equal((await h.send('owner', 'DELETE', ROUTE_B)).status, 200)
  await tick()
  const mark = h.wire.length
  assert.equal((await h.send('member', 'GET', ROUTE_C)).status, 401)
  assert.deepEqual(
    h.wire.slice(mark).filter(w => w.startsWith(`GET ${ROUTE_A} tok-`)),
    [`GET ${ROUTE_A} tok-member-aaaaaaaaaaaa`],
    'the wire liveness route is re-probed and answers 2xx',
  )
  for (const kind of [
    'broker.persona_credential_died',
    'broker.session_route_quarantined',
    'broker.session_self_brick_quarantined',
    'broker.persona_dead',
  ])
    assert.equal(h.all(kind).length, 0, kind)
  for (const handle of ['owner', 'member'])
    assert.equal(await h.deniedPreWire(handle, 'DELETE', ROUTE_B), null, handle)
})

test('FP pin: a shareable public 200 on route A never counts as credential-dependent liveness', async t => {
  const h = harness([bearer('member', 't1'), bearer('owner', 't1')], {
    cascade: true,
    publicMe: true,
  })
  t.after(h.dispose)
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 200)
  await tick()
  assert.equal((await h.send('owner', 'DELETE', ROUTE_B)).status, 200)
  await tick()
  const mark = h.wire.length
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 401)
  assert.deepEqual(
    h.wire.slice(mark),
    [`GET ${ROUTE_A} tok-member-aaaaaaaaaaaa`],
    'no liveness template, no probe',
  )
  assert.equal(h.all('broker.persona_credential_died').length, 0)
  assert.equal(h.all('broker.session_self_brick_quarantined').length, 0)
  assert.equal(await h.deniedPreWire('owner', 'DELETE', ROUTE_B), null)
})

test("FP pin: another declared tenant's 2xx mutation is never blamed as the credential killer", async t => {
  const h = harness([bearer('member', 't1'), bearer('foreign', 't2'), bearer('bystander', 't3')], {
    cascade: true,
  })
  t.after(h.dispose)
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 200)
  await tick()
  assert.equal((await h.send('foreign', 'DELETE', ROUTE_B)).status, 200)
  await tick()
  // The member's credential dies for a reason unrelated to the foreign tenant's mutation.
  h.live.delete('tok-member-aaaaaaaaaaaa')
  assert.equal((await h.send('member', 'GET', ROUTE_A)).status, 401)
  assert.equal(h.all('broker.persona_dead').length, 1)
  assert.equal(h.all('broker.persona_credential_died').length, 0)
  assert.equal(h.all('broker.session_route_quarantined').length, 0)
  // Only the pre-existing per-persona self-brick quarantine of the on-origin mutator applies (no shared quarantine).
  assert.equal(await h.deniedPreWire('bystander', 'DELETE', ROUTE_B), null)
})

test('the safety rule routes destructive writes to isolated prove rounds within the pinned prompt token budget', () => {
  assert.match(
    NON_DESTRUCTIVE_SAFETY_RULES,
    /test state-changing writes \(POST \/ PATCH \/ DELETE\)/,
  )
  assert.match(
    NON_DESTRUCTIVE_SAFETY_RULES,
    /A lab fork discards its writes; writes that reach the live target persist, so there probe\nrecords your script created/,
  )
  assert.doesNotMatch(NON_DESTRUCTIVE_SAFETY_RULES, /kovo\.probe writes persist/)
  assert.doesNotMatch(NON_DESTRUCTIVE_SAFETY_RULES, /never DELETE/)
  assert.equal(NON_DESTRUCTIVE_SAFETY_RULES.split('\n').length, 3)
  const res = spawnSync(process.execPath, ['scripts/lib/session-prompt-token-budget.mts'], {
    encoding: 'utf8',
  })
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /^PASS session prompt tokens /)
})
