/**
 * Header-carried (bearer / API-key) credential death attribution (in-process, no network): a bearer persona whose
 * credential-dependent known-`2xx` liveness route answers `401` after a same-tenant persona's `2xx` mutation (a cascade
 * delete revoking sibling tokens) emits `broker.persona_credential_died` blaming that `(method, template)` and
 * quarantines it for EVERY shared persona of the run. FP pins: a one-off `401` on a foreign route while the liveness
 * route still answers `2xx` blames nothing; a shareable (`Cache-Control: public`) `200` never becomes liveness; a
 * mutation of another declared tenant is never blamed. The safety prompt stays within its pinned token budget.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import type { WireSessionCookies } from '../src/server/boundary/transport/persona-death-attribution.ts'
import { personaSessionKeeperKey } from '../src/server/broker-session-isolation.ts'
import { NON_DESTRUCTIVE_SAFETY_RULES } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-bearer-credential-death'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
const NO_JAR: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
const PUBLIC_200 = { ...NO_HEADERS, headers: { 'cache-control': 'public, max-age=600' } }
const ROUTE_A = '/api/me'
const ROUTE_B = '/api/orgs/{id}'
const ROUTE_C = '/api/orgs/{id}/members'

const bearer = (handle: string, tenantRef: string | null): ResolvedPersona =>
  ({
    ...{ id: `p_${handle}`, handle, authKind: 'bearer', secret: `Bearer tok-${handle}` },
    ...{ headerName: null, tenantRef },
  }) as unknown as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[] = []) {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const all = (kind: string) => events.filter(e => e.kind === kind)
  return { host, all, probed, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  template: string,
  status: number,
  startedAt: number,
  method = 'GET',
): CustodyExchange {
  const handle = String((p as { handle: string }).handle)
  return {
    ...{ runKey: RUN, personaKey: personaSessionKeeperKey(RUN, handle, null), handle, persona: p },
    ...{ origin: ORIGIN, pathAndQuery: template.replace('{id}', '7'), template, method },
    ...{
      mutating: method !== 'GET',
      status,
      startedAt,
      wireCookies: NO_JAR,
      callerAuthHeaders: [],
    },
  }
}

const hop = (handle: string, template: string, method: string) => ({
  ...{ runKey: RUN, handle, isolated: false, method, lane: null, origin: ORIGIN },
  ...{ template, pathname: template.replace('{id}', '7') },
})

const recover = (c: PersonaAuthCustody, x: CustodyExchange, host: CustodyHost) =>
  c.recover(x, { Authorization: 'Bearer t' }, STATIC, false, host)

test('a same-tenant 2xx mutation followed by a 401 on the known-2xx liveness route is blamed and quarantined', async () => {
  const [member, owner, other] = [
    bearer('member', 't1'),
    bearer('owner', 'T1 '),
    bearer('other', 't2'),
  ]
  const custody = new PersonaAuthCustody()
  const { host, all, set } = fakeHost()
  set(10)
  custody.observe(exchange(member, ROUTE_A, 200, 10), NO_HEADERS, host)
  set(20)
  custody.observe(exchange(owner, ROUTE_B, 200, 20, 'DELETE'), NO_HEADERS, host)
  set(30)
  await recover(custody, exchange(member, ROUTE_A, 401, 30), host)

  const died = all('broker.persona_credential_died')
  assert.equal(died.length, 1)
  assert.deepEqual(
    { ...died[0]?.detail },
    {
      ...{ persona: 'member', livenessTemplate: ROUTE_A, blamedPersona: 'owner' },
      ...{ method: 'DELETE', template: ROUTE_B, origin: ORIGIN, pathname: '/api/orgs/7' },
    },
  )
  assert.equal(all('broker.persona_dead').length, 1, 'the death itself stays a raw host fact')
  // Every shared persona — the killer, the dead one and other tenants alike — is denied the route before the wire.
  for (const handle of ['owner', 'member', 'other']) {
    const denial = custody.preWireDenial(hop(handle, ROUTE_B, 'DELETE'), {}, 40)
    assert.match(denial?.message ?? '', /Quarantined: DELETE \/api\/orgs\/\{id\}/, handle)
  }
  assert.equal((other as { tenantRef: string }).tenantRef, 't2', 'quarantine crosses tenants')
  assert.equal(custody.preWireDenial(hop('other', ROUTE_C, 'DELETE'), {}, 40), null)
  assert.equal(
    custody.preWireDenial(hop('other', ROUTE_B, 'DELETE'), {}, 40)?.reasonCode,
    'broker_denied',
  )
  // Isolated sessions and explicit opt-ins stay admitted; the quarantine is run-scoped.
  assert.equal(
    custody.preWireDenial({ ...hop('other', ROUTE_B, 'DELETE'), isolated: true }, {}, 40),
    null,
  )
  custody.disposeRun(RUN)
  assert.equal(custody.preWireDenial(hop('other', ROUTE_B, 'DELETE'), {}, 40), null)
})

test('FP pin: a one-off 401 on a foreign-tenant route while the liveness route still answers 2xx blames nothing', async () => {
  const [member, owner] = [bearer('member', 't1'), bearer('owner', 't1')]
  const custody = new PersonaAuthCustody()
  const { host, all, probed, set } = fakeHost(['alive'])
  set(10)
  custody.observe(exchange(member, ROUTE_A, 200, 10), NO_HEADERS, host)
  set(20)
  custody.observe(exchange(owner, ROUTE_B, 200, 20, 'DELETE'), NO_HEADERS, host)
  set(30)
  await recover(custody, exchange(member, ROUTE_C, 401, 30), host)
  assert.deepEqual(probed, [ROUTE_A], 'the wire liveness route is re-probed and answers 2xx')
  for (const kind of [
    'broker.persona_credential_died',
    'broker.session_route_quarantined',
    'broker.session_self_brick_quarantined',
    'broker.persona_dead',
  ])
    assert.equal(all(kind).length, 0, kind)
  for (const handle of ['owner', 'member'])
    assert.equal(custody.preWireDenial(hop(handle, ROUTE_B, 'DELETE'), {}, 40), null, handle)
  custody.disposeRun(RUN)
})

test('FP pin: a shareable public 200 on route A never counts as credential-dependent liveness', async () => {
  const [member, owner] = [bearer('member', 't1'), bearer('owner', 't1')]
  const custody = new PersonaAuthCustody()
  const { host, all, probed, set } = fakeHost(['dead'])
  set(10)
  custody.observe(exchange(member, ROUTE_A, 200, 10), PUBLIC_200, host)
  set(20)
  custody.observe(exchange(owner, ROUTE_B, 200, 20, 'DELETE'), NO_HEADERS, host)
  set(30)
  await recover(custody, exchange(member, ROUTE_A, 401, 30), host)
  assert.deepEqual(probed, [], 'no liveness template, no probe')
  assert.equal(all('broker.persona_credential_died').length, 0)
  assert.equal(all('broker.session_self_brick_quarantined').length, 0)
  assert.equal(custody.preWireDenial(hop('owner', ROUTE_B, 'DELETE'), {}, 40), null)
  custody.disposeRun(RUN)
})

test("FP pin: another declared tenant's 2xx mutation is never blamed as the credential killer", async () => {
  const [member, foreign] = [bearer('member', 't1'), bearer('foreign', 't2')]
  const custody = new PersonaAuthCustody()
  const { host, all, set } = fakeHost()
  set(10)
  custody.observe(exchange(member, ROUTE_A, 200, 10), NO_HEADERS, host)
  set(20)
  custody.observe(exchange(foreign, ROUTE_B, 200, 20, 'DELETE'), NO_HEADERS, host)
  set(30)
  await recover(custody, exchange(member, ROUTE_A, 401, 30), host)
  assert.equal(all('broker.persona_dead').length, 1)
  assert.equal(all('broker.persona_credential_died').length, 0)
  assert.equal(all('broker.session_route_quarantined').length, 0)
  // Only the pre-existing per-persona self-brick quarantine of the on-origin mutator applies (no shared quarantine).
  assert.equal(custody.preWireDenial(hop('bystander', ROUTE_B, 'DELETE'), {}, 40), null)
  custody.disposeRun(RUN)
})

test('the safety rule routes destructive writes to isolated prove rounds within the pinned prompt token budget', () => {
  assert.match(NON_DESTRUCTIVE_SAFETY_RULES, /no destructive writes in shared explore/)
  assert.match(NON_DESTRUCTIVE_SAFETY_RULES, /kovo-run --prove call or\s+kovo\.fork\(\)/)
  assert.doesNotMatch(NON_DESTRUCTIVE_SAFETY_RULES, /never DELETE/)
  assert.match(NON_DESTRUCTIVE_SAFETY_RULES, /send only the unauthorized principal_a/)
  const res = spawnSync(process.execPath, ['scripts/lib/session-prompt-token-budget.mts'], {
    encoding: 'utf8',
  })
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /^PASS session prompt tokens /)
})
