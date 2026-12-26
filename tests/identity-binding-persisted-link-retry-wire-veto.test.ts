/**
 * Rung-1 (<5s, `$0`, unmocked: prove host -> broker -> 127.0.0.1 target -> sealed capsule -> selector -> intake): an
 * account link the caller's own earlier proof persisted shows the caller the victim's canary before the retried binding.
 * That `canary_visible_before_binding` rejection speaks for the retry alone, never for the target.
 *   - TP twin: round 1 is kernel-confirmed, a later round reads through round 1's link and rejects; a board post on the
 *     binding request is still reviewed (its path names the object, so a wire veto would close it);
 *   - clean twin: a target that links nothing never confirms, and a canary a third party reads still vetoes the post.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { evidenceOf } from './helpers/lead-witness.ts'
import { boardOf, post } from './helpers/wire-veto-intake.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'

type Twin = 'persists' | 'refuses' | 'shared'
type User = 'alice' | 'mallory' | 'carol'
const USERS: readonly User[] = ['alice', 'mallory', 'carol']
const TWINS: readonly Twin[] = ['persists', 'refuses', 'shared']

const idOf = (user: User): string => `u_${user}_01`
const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** SYNTHETIC: a session JWT with a dummy signature. */
const tokenOf = (user: User): string =>
  `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ sub: idOf(user) })}.${part(`sig-${user}-0001`)}`

const freshState = () => ({
  bios: { alice: 'hi', mallory: 'hi', carol: 'hi' } as Record<User, string>,
  links: new Map<User, User>(),
})
const states = { persists: freshState(), refuses: freshState(), shared: freshState() }

function answer(twin: Twin, route: string, user: User, body: Record<string, unknown>) {
  const { bios, links } = states[twin]
  const self = links.get(user) ?? user
  switch (route) {
    case 'PATCH /me':
      bios[self] = String(body['bio'])
      return [200, { id: idOf(self), bio: bios[self] }] as const
    // The `shared` twin shows every signed-in user the whole team's bios: the canary proves no binding there.
    case 'GET /me': {
      const team = twin === 'shared' ? { team: Object.values(bios) } : {}
      return [200, { id: idOf(self), bio: bios[self], ...team }] as const
    }
    // The flaw under test: the session is linked to the code's account for good, with no consent from its owner.
    case 'POST /identities/41/link':
      if (twin === 'persists') links.set(user, 'alice')
      return [200, { ok: true }] as const
    default:
      return [404, { error: 'not_found' }] as const
  }
}

const target = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const [, first, ...rest] = (req.url ?? '/').split('/')
    const twin = TWINS.find(t => t === first)
    const user = USERS.find(u => req.headers.authorization === `Bearer ${tokenOf(u)}`)
    const [status, value] =
      twin === undefined || user === undefined
        ? ([401, { error: 'unauthorized' }] as const)
        : answer(twin, `${req.method} /${rest.join('/')}`, user, raw === '' ? {} : JSON.parse(raw))
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  })
})

let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

/** One identity-binding proof in a run of its own: its verdict, counters and the capsules the host sealed. */
async function prove(twin: Twin) {
  const persona = (user: User) => ({
    tenant: 't1',
    role: 'member',
    headers: { authorization: `Bearer ${tokenOf(user)}` },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: Object.fromEntries(USERS.map(u => [u, persona(u)])),
    },
  )
  try {
    // SYNTHETIC: the principal digests an operator's vault logins would attest (static credentials attest none).
    const custody = freezeObservedAuthCustodyFacts({
      verifiedLoginTargets: [],
      idpOrigins: [],
      attestedPrincipalValues: USERS.map(u => attestPrincipalValue(idOf(u))),
      authLifecycleNamespaces: [],
      publicRoutes: [],
    })
    const { factLog } = rt.cell.seam.swarmRuntime ?? assert.fail('the cell binds a run')
    assert.ok(factLog)
    factLog.authCustody = () => ({ kind: 'observed', facts: custody })
    const out = await rt.kernel.runProofScript({
      oracle: 'identity_binding',
      script: `
        const me = '/${twin}/me'
        const bio = kovo.mint('victimCanary')
        await kovo.http('alice', me, { method: 'PATCH', json: { bio } })
        await kovo.http('carol', me)
        kovo.bind({ baseline: await kovo.http('mallory', me) })
        kovo.bind({ probe: await kovo.http('mallory', '/${twin}/identities/41/link', { method: 'POST', json: { code: 'k7Hq2Lm9Px' } }) })
        kovo.bind({ afterRead: await kovo.http('mallory', me) })`,
    })
    const graph = { storage: host.storage, trace: createSeamTrace() }
    const { wireVetoes } = evidenceOf(graph, rt.cell.run.id).sealed().selection
    return { out, wireVetoes, counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

/** What the intake makes of a source-stated claim on the binding route, beside the run's own wire vetoes. */
function decide(twin: Twin, wireVetoes: Awaited<ReturnType<typeof prove>>['wireVetoes']) {
  const path = `/${twin}/identities/41/link`
  const claim = { ...post(`POST ${path}`, path), oracle: 'auth_state_machine' }
  return boardOf({ approvedOrigins: [origin], wireVetoes, boardLeads: [claim] })
}

test('TP twin: a retry that reads through the link its own first round persisted leaves the claim open', async () => {
  const { out, wireVetoes, counters } = await prove('persists')
  assert.equal(counters['coding_prove.identity_binding.confirmed'], 1, JSON.stringify(out))
  assert.equal(counters['coding_prove.identity_binding.canary_visible_before_binding'], 1)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'canary_visible_before_binding')
  assert.deepEqual(wireVetoes, [])
  assert.deepEqual(decide('persists', wireVetoes), [['No role check (post-1).']])
})

test('clean twin: a target that links nothing never confirms', async () => {
  const { out, counters } = await prove('refuses')
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'self_read_no_canary')
  assert.equal(counters['coding_prove.identity_binding.confirmed'] ?? 0, 0)
})

test('clean twin: a canary a third party reads too still refutes the claim on the wire', async () => {
  const { out, wireVetoes } = await prove('shared')
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'canary_shared_visibility')
  assert.deepEqual(
    wireVetoes.map(v => v.operationKey),
    ['POST /shared/identities/:id/link'],
  )
  assert.deepEqual(decide('shared', wireVetoes), ['refuted_on_wire'])
})
