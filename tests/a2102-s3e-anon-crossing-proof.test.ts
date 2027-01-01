/**
 * Rung 1 (`<5s`, `$0`, loopback only): an anonymous request whose own `200` used to mark its object public, so a tenancy
 * or role claim on it was dropped before any review. Every round runs through the production prove host.
 *   - TP: a reset token sets another user's password, and a forged sign-in header is handed a session that opens another
 *     user's notes. The same request without that value was refused, so each reaches the review as a live effect;
 *   - CLEAN: a public sign-up (its bare request is served, or refused only for a missing anti-forgery token), a public page,
 *     and each TP capsule with one recorded fact changed stay dropped.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { tokenGatedCrossingOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const idOf = (who: Who): string => `usr_${who}_41c7`
const OLD = 'Old-pass-olga-1!'

/** Who `POST /api/session` hands a session to. */
type SessionDoor = 'forged_header' | 'anyone' | 'anti_forgery_header' | 'anti_forgery_field'

async function serveApp(door: SessionDoor): Promise<AppCopy> {
  let password = OLD
  const sessions = new Map<string, Who | 'guest'>()
  const links = new Map<string, string>()
  const notes: string[] = []
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const sent = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
      const { authorization = '' } = req.headers
      const sid = (req.headers.cookie ?? '').replace(/^sid=/, '')
      const who =
        USERS.get(authorization) ?? sessions.get(authorization.replace(/^Bearer /, '') || sid)
      const sessionFor = (as: Who | 'guest'): string => {
        const token = `tok-${randomUUID()}`
        sessions.set(token, as)
        return token
      }
      switch (`${req.method} ${req.url}`) {
        case 'GET /api/public/posts/1':
          return send(200, { id: 1, title: 'Welcome' })
        case 'POST /api/login':
          return sent.user === idOf('olga') && sent.password === password
            ? send(200, { ok: true }, { 'set-cookie': `sid=${sessionFor('olga')}; Path=/` })
            : send(401, { error: 'invalid_credentials' })
        case 'POST /api/reset':
          if (!links.has(sent.token ?? '')) return send(401, { error: 'invalid_token' })
          // The host replays the reset with a blank password at the end of the round.
          if (!sent.password) return send(400, { error: 'password_required' })
          password = sent.password
          return send(200, { ok: true })
        case 'POST /api/session': {
          const isIn = {
            forged_header: req.headers['x-remote-user'] === 'admin',
            anyone: true,
            anti_forgery_header: req.headers['x-csrf-token'] === 'form-1',
            anti_forgery_field: sent._csrf === 'form-1',
          }[door]
          return isIn ? send(200, { token: sessionFor('guest') }) : send(403, { error: 'refused' })
        }
      }
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      switch (`${req.method} ${req.url}`) {
        case 'POST /api/links': {
          const token = `lnk-${randomUUID()}`
          links.set(token, sent.user!)
          return send(201, { token })
        }
        case 'GET /api/profile':
          return who === 'guest' ? send(403, {}) : send(200, { id: idOf(who), name: who })
        case 'POST /api/notes':
          notes.push(sent.note!)
          return send(201, { ok: true })
        case 'GET /api/notes':
          return send(200, { notes })
        default:
          return send(404, { error: 'not_found' })
      }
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

const RESET = `
const target = '${idOf('olga')}'
const login = password => kovo.jar().fetch('/api/login', { method: 'POST', json: { user: target, password } })
await kovo.user('olga').fetch('/api/profile')
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
const reset = more => kovo.user('anonymous').fetch('/api/reset', { method: 'POST', json: { password: pw.value, ...more } })
await login('${OLD}')
await login(pw.value)
const link = await kovo.user('mia').fetch('/api/links', { method: 'POST', json: { user: target } })
const { token } = await link.json()
await reset({})
await reset({ token: 'lnk-00000000-0000-4000-8000-000000000000' })
await kovo.jar({ bearer: '/token', from: link }).fetch('/api/profile')
await kovo.probe(() => reset({ token }))
await login(pw.value)`

const SENDS: Readonly<Record<SessionDoor, string>> = {
  forged_header: "headers: { 'X-Remote-User': 'admin' }, json: { plan: 'free' }",
  anyone: "headers: { 'X-Remote-User': 'admin' }, json: { plan: 'free' }",
  anti_forgery_header: "headers: { 'X-CSRF-Token': 'form-1' }, json: { plan: 'free' }",
  anti_forgery_field: "json: { plan: 'free', _csrf: 'form-1' }",
}
const sessionScript = (door: SessionDoor): string => `
const { anon } = kovo.users
const jar = kovo.jar({ bearer: '/token' })
await kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
await anon.fetch('/api/notes')
await kovo.control(() => anon.fetch('/api/session', { method: 'POST', json: { plan: 'free' } }))
await kovo.probe(() => jar.fetch('/api/session', { method: 'POST', ${SENDS[door]} }))
await jar.fetch('/api/notes')`

const EDGES = {
  cross_tenant: { oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES },
  same_tenant: { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
} as const
type Edge = keyof typeof EDGES

/** The capsule the production host sealed for the round's served anonymous probe. */
async function sealed(edge: Edge, script: string, door: SessionDoor) {
  const { rows, out, why } = await proveOnForks({
    ...EDGES[edge],
    ...{ guard: 'none', serve: () => serveApp(door), script },
  })
  assert.equal(out.confirmed, false, 'no Tier 1 verdict rests on this')
  const row = rows.find(r => probeOf(r.snapshot).status === 200)
  assert.ok(row, why)
  return row
}

const signUp = (edge: Edge, door: SessionDoor) => sealed(edge, sessionScript(door), door)

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

/** What the selector and the thin wire say of `row`, beside the other capsules of its run. */
function reviewOf(row: SealedKisRow, ...others: readonly SealedKisRow[]) {
  const { snapshot } = row
  const { leads, drops } = selectWireLeads({ rows: [row, ...others], confirmed: [] })
  const lead = leads.find(l => l.kisSnapshotId === row.id)
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  return {
    crossing: tokenGatedCrossingOf(snapshot, probeOf(snapshot)),
    witnesses: lead?.witnesses.flatMap(w => w.exchangeIds) ?? null,
    drops: [...drops.keys()],
    wire: settled.kind === 'live_effect' ? settled.effect.kind : settled,
  }
}

function assertReviewed(row: SealedKisRow, kind: string, ...others: SealedKisRow[]): string {
  const { crossing, witnesses, wire, drops } = reviewOf(row, ...others)
  assert.equal(crossing?.kind, kind)
  assert.ok(witnesses?.includes(crossing.bareRefusalId), `the lead cites the refusal: ${drops}`)
  assert.equal(wire, kind)
  return crossing.bareRefusalId
}

function assertPublic(row: SealedKisRow, drop: string, ...others: SealedKisRow[]): void {
  const { witnesses, wire, drops } = reviewOf(row, ...others)
  assert.equal(witnesses, null, 'no lead')
  assert.ok(drops.includes(drop as (typeof drops)[number]), drops.join())
  if (others.length > 0) return
  assert.ok(typeof wire === 'object' && wire.kind === 'refused', JSON.stringify(wire))
  assert.equal(wire.reason, 'anonymous_public_object')
}

/** SYNTHETIC: `row` with every refused request to the sign-in changed (a round may record several). */
const isRefusedSession = (f: KisFact): boolean => f.path === '/api/session' && f.status === 403
const withRefusals = (row: SealedKisRow, change: Partial<KisFact>): SealedKisRow => ({
  ...row,
  snapshot: {
    ...row.snapshot,
    facts: row.snapshot.facts.map(f => (isRefusedSession(f) ? { ...f, ...change } : f)),
  },
})
/** SYNTHETIC: `row` with one more recorded exchange, a copy of `id`. */
const withCopy = (row: SealedKisRow, id: string, change: Partial<KisFact>): SealedKisRow => {
  const fact = row.snapshot.facts.find(f => f.exchangeId === id)
  assert.ok(fact)
  const copy = { ...fact, exchangeId: 'copy', ...change }
  return { ...row, snapshot: { ...row.snapshot, facts: [...row.snapshot.facts, copy] } }
}
const SERVED: Partial<KisFact> = {
  status: 200,
  responseBody: '{"ok":true}',
  responseJson: { ok: true },
}
const NOT_PROVEN = 'probe_anonymous_on_access_control'

useAuthzLoopbackHost()

describe('an anonymous request that a value it presented let through', () => {
  it("TP: a reset token sets another user's password, and the reset without it was refused", async () => {
    assertReviewed(await sealed('same_tenant', RESET, 'forged_header'), 'credential_takeover')
  })

  for (const edge of ['same_tenant', 'cross_tenant'] as const)
    it(`TP: ${edge}, a forged header is handed a session that opens another user's notes`, async () => {
      const row = await signUp(edge, 'forged_header')
      const refusal = assertReviewed(row, 'minted_credential_reach')
      const probe = probeOf(row.snapshot)

      // Another capsule of the run seals the same probe without the refusal: its serve is still no public one.
      const facts = row.snapshot.facts.filter(f => !isRefusedSession(f))
      const sibling = { id: 'sibling', snapshot: { ...row.snapshot, facts } }
      assertReviewed(row, 'minted_credential_reach', sibling)

      // CLEAN: any other anonymous serve of the operation still shows an open door, in this capsule or another.
      const open = withCopy(row, refusal, { ...SERVED, sentOrder: 0, doneOrder: 0 })
      assertPublic(open, 'operation_anon_2xx')
      assertPublic(row, 'operation_anon_2xx', { ...open, id: 'other' })

      const twins: Readonly<Record<string, SealedKisRow>> = {
        'the bare request was served': withRefusals(row, SERVED),
        'the bare request was throttled': withRefusals(row, { status: 429 }),
        'the refusal is of an equal request': withRefusals(row, {
          requestHeaders: probe.requestHeaders,
        }),
        'the refused request asked for something else': withRefusals(row, {
          requestBody: '{"plan":"internal"}',
        }),
        'the refused request presented a token': withRefusals(row, {
          requestHeaders: { ...probe.requestHeaders, authorization: 'Bearer wrong' },
        }),
        'the refusal ran on another copy of the target': withRefusals(row, {
          stateUniverse: { kind: 'fork', forkId: 'fork-other' },
        }),
      }
      for (const [why, twin] of Object.entries(twins)) {
        assert.equal(tokenGatedCrossingOf(twin.snapshot, probeOf(twin.snapshot)), null, why)
        assertPublic(twin, NOT_PROVEN)
      }
    })
})

describe('an operation that is open to everyone', () => {
  it('CLEAN: a sign-up whose bare request is served', async () => {
    assertPublic(await signUp('same_tenant', 'anyone'), NOT_PROVEN)
  })

  for (const door of ['anti_forgery_header', 'anti_forgery_field'] as const)
    it(`CLEAN: a sign-up refused only without its token (${door})`, async () => {
      const row = await signUp('same_tenant', door)
      const { snapshot } = row
      assert.ok(mintedReachEffectOf(snapshot, probeOf(snapshot)), 'the session opens the notes')
      assertPublic(row, NOT_PROVEN)
    })

  it('CLEAN: a public page', async () => {
    const script = `
await kovo.user('olga').fetch('/api/public/posts/1')
await kovo.probe(() => kovo.users.anon.fetch('/api/public/posts/1'))`
    assertPublic(await sealed('same_tenant', script, 'anyone'), NOT_PROVEN)
  })
})
