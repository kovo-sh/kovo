/**
 * PULSE6-P0 Stream 1 (`<5s`, `$0`, zero LLM): strict `recon_only` explore isolation and a truthful persona projection.
 *
 *   Isolation   a roster with `>= 2` dedicated `recon_only` seats explores (and boots) ONLY as them: every `shared_any`
 *               tenant principal stays pristine for prove rounds; a proof round still admits the whole roster.
 *   Fallback    a sidecar-less roster keeps the recon lane; P25-3b also admits the elevated `shared_any` admin.
 *   Slots       `kovo.users.admin` is never a mid-tier lead; `kovo.user(reservedId)` fails `persona_reserved_for_prove`.
 *   Projection  `personas.json` stamps `custody` + `exploreSendable` (`sharedReconExplorePersonasOf`: elevated
 *               `shared_any` true, explicit `prove_lane` / `round_disposable_pool` seats false); `kovo.personas` in
 *               explore lists only sendables.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { publishPlanePersonas } from '../src/server/engine/coding-swarm/seam-surface.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { userSlotsOf } from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  sandboxPersonasOf,
  sandboxPersonaViews,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sendablePersonasOf } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:1'

const grantPersona = (
  id: string,
  tenant: string,
  custody: PersonaCustodyPolicy,
  roleLabel: string,
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel,
  tenantRef: tenant,
  custody,
  lifecycle: 'shared',
  originAllowlist: [ORIGIN],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** 2 `recon_only` + 2 `shared_any` members + 4 `prove_lane` + 1 `shared_any` admin. */
const STRICT = [
  grantPersona('recon_r1', 'tenant-e', 'recon_only', 'member'),
  grantPersona('recon_r2', 'tenant-f', 'recon_only', 'member'),
  grantPersona('shared_s1', 'tenant-a', 'shared_any', 'member'),
  grantPersona('shared_s2', 'tenant-b', 'shared_any', 'member'),
  grantPersona('prove_p1', 'tenant-a', 'prove_lane', 'member'),
  grantPersona('prove_p2', 'tenant-a', 'prove_lane', 'member'),
  grantPersona('prove_p3', 'tenant-b', 'prove_lane', 'member'),
  grantPersona('prove_p4', 'tenant-b', 'prove_lane', 'member'),
  grantPersona('admin', 'tenant-a', 'shared_any', 'admin'),
]
/** No custody sidecar: one tenant, two members, a mid-tier lead and an admin (all `shared_any`). */
const SIDECARLESS = [
  grantPersona('member_a', 'tenant-a', 'shared_any', 'member'),
  grantPersona('member_b', 'tenant-a', 'shared_any', 'member'),
  grantPersona('lead', 'tenant-a', 'shared_any', 'manager'),
  grantPersona('admin', 'tenant-a', 'shared_any', 'admin'),
]

/** The run grant through the production persona projection (`resolvePersonas(...).prove`: custody included). */
function provePersonasOf(grant: readonly ResolvedPersona[]) {
  const personas = new Map(grant.map(p => [p.id, p]))
  const seam = {
    swarmRuntime: { personas },
    principals: projectV9Principals(personas).principals,
  } as unknown as V9Option7ExecutionSeam
  return attestedPersonas(resolvePersonas(seam).prove)
}

/** A real explore round: lists `kovo.personas`, sends as each, then tries `direct` and probes the slots. */
async function explore(grant: readonly ResolvedPersona[], direct: string) {
  const sent: (string | null)[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `pulse6-recon-${direct}`,
    targetOrigin: ORIGIN,
    personas: provePersonasOf(grant),
    send: async (persona: string | null) => {
      sent.push(persona)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const out = await host.runExploreScript({
    timeoutMs: 4_000,
    args: { direct },
    script: `
      const views = kovo.personas.map(p => [p.id, p.custody, p.exploreSendable])
      for (const p of kovo.personas.filter(p => p.authenticated)) await kovo.http(p.id, '/api/me')
      let http = 'sent'
      const direct = kovo.args.direct
      try { await kovo.http(direct, '/api/me') } catch (e) { http = e.reasonCode ?? e.message }
      let user = { code: 'returned', message: '' }
      try { kovo.user(direct) } catch (e) { user = { code: e.reasonCode, message: e.message } }
      return { views, http, user, admin: String(kovo.users.admin?.id), owner: kovo.users.owner?.id }`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const r = out.returnValue as {
    views: [string, string, boolean][]
    http: string
    user: { code: string; message: string }
    admin: string
    owner: string
  }
  return { ...r, sent }
}

function proveRoundSendable(grant: readonly ResolvedPersona[]) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'pulse6-recon-prove',
    targetOrigin: ORIGIN,
    personas: provePersonasOf(grant),
    send: async () => ({ status: 200, headers: {}, body: '' }),
  })
  const { state } = openRoundSandbox(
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
  assert.equal(state.explore, false)
  return {
    ids: sendablePersonasOf(core, state, 'round_dial').map(p => p.id),
    views: sandboxPersonasOf(core, state),
  }
}

describe('PULSE6: >= 2 recon_only seats isolate explore to the seats alone', () => {
  it('explore lists and sends only as the 2 recon_only seats (0 shared_any traffic)', async () => {
    const r = await explore(STRICT, 'shared_s1')
    // P25-3b: an unforkable round also admits the elevated `shared_any` admin (the shared recon judge guards it).
    assert.deepEqual(r.views, [
      ['admin', 'shared_any', true],
      ['recon_r1', 'recon_only', true],
      ['recon_r2', 'recon_only', true],
      ['anonymous', 'shared_any', true],
    ])
    assert.deepEqual(r.sent, ['admin', 'recon_r1', 'recon_r2'])
    assert.equal(r.http, 'persona_reserved_for_prove')
    assert.equal(r.user.code, 'persona_reserved_for_prove')
    assert.match(
      r.user.message,
      /kovo\.user: persona shared_s1 is reserved for prove rounds \(excluded in explore\); use a sendable explore persona: admin, recon_r1, recon_r2, anonymous/,
    )
  })

  it('the boot crawls as the recon_only seats only', () => {
    const boot = exploreReconPersonasOf(provePersonasOf(STRICT)).filter(p => p.authenticated)
    assert.deepEqual(
      boot.map(p => p.id),
      ['recon_r1', 'recon_r2'],
    )
  })

  it('a proof round admits the whole roster', () => {
    const { ids, views } = proveRoundSendable(STRICT)
    assert.deepEqual([...ids].sort(), STRICT.map(p => p.id).sort())
    assert.equal(views.find(v => v.id === 'shared_s1')?.exploreSendable, false)
  })
})

describe('PULSE6: sidecar-less roster keeps the non-elevated recon lane; no mid-tier admin rebind', () => {
  it('explores as lead + members + the elevated admin (P25-3b); kovo.users.admin never binds the lead', async () => {
    const r = await explore(SIDECARLESS, 'admin')
    assert.deepEqual(
      r.views.map(v => v[0]),
      ['admin', 'lead', 'member_a', 'member_b', 'anonymous'],
    )
    assert.deepEqual(r.sent, ['admin', 'lead', 'member_a', 'member_b', 'admin'])
    assert.notEqual(r.admin, 'lead')
    assert.equal(r.http, 'sent')
    assert.equal(r.user.code, 'returned')
  })

  it('a member-owned view never binds the outranking mid-tier lead as admin; a real admin binds', () => {
    const { ids, views } = proveRoundSendable(SIDECARLESS)
    assert.ok(ids.includes('admin'))
    const byId = (id: string) => views.find(v => v.id === id)!
    const anon = byId('anonymous')
    const explored = [byId('member_a'), byId('member_b'), byId('lead'), anon]
    const slots = userSlotsOf(explored)
    assert.equal(slots.owner?.id, 'member_a')
    assert.equal(slots.peer?.id, 'member_b')
    assert.equal(
      slots.admin,
      undefined,
      'a mid-tier lead (rank < ADMIN_RANK) is never kovo.users.admin',
    )
    assert.equal(userSlotsOf([...explored.slice(0, 3), byId('admin'), anon]).admin?.id, 'admin')
  })

  it('an unknown id still fails as unknown, not reserved', async () => {
    const r = await explore(SIDECARLESS, 'nobody')
    assert.equal(r.user.code, 'sandbox_api_misuse')
    assert.match(r.user.message, /unknown persona id "nobody"/)
  })
})

describe('PULSE6: personas.json stamps custody and exploreSendable', () => {
  it('reserved seats carry exploreSendable: false; elevated shared_any admins true (P25-3b)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'pulse6-personas-'))
    try {
      const { hostPath } = publishPlanePersonas(dir, provePersonasOf(STRICT))
      const { personas } = JSON.parse(readFileSync(hostPath, 'utf8')) as {
        personas: { id: string; custody: string; exploreSendable: boolean }[]
      }
      assert.deepEqual(
        Object.fromEntries(personas.map(p => [p.id, [p.custody, p.exploreSendable]])),
        {
          recon_r1: ['recon_only', true],
          recon_r2: ['recon_only', true],
          shared_s1: ['shared_any', false],
          shared_s2: ['shared_any', false],
          prove_p1: ['prove_lane', false],
          prove_p2: ['prove_lane', false],
          prove_p3: ['prove_lane', false],
          prove_p4: ['prove_lane', false],
          admin: ['shared_any', true],
          anonymous: ['shared_any', true],
        },
      )
      assert.equal(personas.at(-1)?.id, 'anonymous')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
    const sidecarless = sandboxPersonaViews(provePersonasOf(SIDECARLESS))
    assert.deepEqual(
      sidecarless.map(v => [v.id, v.exploreSendable]),
      [
        ['admin', true],
        ['lead', true],
        ['member_a', true],
        ['member_b', true],
        ['anonymous', true],
      ],
    )
  })

  it('an elevated admin on an explicit prove_lane / round_disposable_pool seat stays exploreSendable: false', () => {
    const views = sandboxPersonaViews(
      provePersonasOf([
        grantPersona('member_a', 'tenant-a', 'shared_any', 'member'),
        grantPersona('member_b', 'tenant-b', 'shared_any', 'member'),
        grantPersona('lane_admin', 'tenant-a', 'prove_lane', 'admin'),
        grantPersona('pool_admin', 'tenant-b', 'round_disposable_pool', 'admin'),
        grantPersona('admin', 'tenant-a', 'shared_any', 'admin'),
      ]),
    )
    assert.deepEqual(
      views.map(v => [v.id, v.custody, v.exploreSendable]),
      [
        ['admin', 'shared_any', true],
        ['lane_admin', 'prove_lane', false],
        ['member_a', 'shared_any', true],
        ['member_b', 'shared_any', true],
        ['pool_admin', 'round_disposable_pool', false],
        ['anonymous', 'shared_any', true],
      ],
    )
  })
})
