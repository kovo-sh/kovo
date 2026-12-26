/**
 * AKS W1d, the AuthZ core projectors over the production in-process seam (no internal mocks): every proof round runs on
 * its own fork, a fresh 127.0.0.1 copy of the app, and the host attests the fork before the cores read the round.
 *
 * The app keeps the finance reports of a workspace to its owner. The vulnerable copy guards the path as sent and routes
 * it decoded, so `/api/%72eports/..` walks past the guard; the clean twins guard the decoded path, or have no guard and
 * serve the reports to every member by design. The second one shows the same reads on the wire as a missing check, so
 * the round is no confirmation: its policy stays open for the source review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ONE_WORKSPACE,
  proveOnForks as prove,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

describe('wire RBAC core on an attested fork', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }

  test('TP twin: a refused member read served in another spelling confirms', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(true),
      guard: 'raw_path',
    })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.projector.pure_settled.wire_rbac'] ?? 0) > 0, why)
    assert.ok((counters['coding_prove.neg_control.refusal_reconfirmed'] ?? 0) > 0, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: readScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('clean twin: a read no member was ever refused is an open policy, never confirmed', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: readScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    const open = 'coding_prove.authz.wire_rbac.effect_policy_open.missing_canonical_wire_403'
    assert.ok((counters[open] ?? 0) > 0, why)
  })
})

/** The owner sets Mia's role; Mia re-sends that request with the owner's role, and the settings open to her. */
const ROLE_SCRIPT = `
const setRole = (who, role) =>
  kovo.http(who, '/api/members/usr_mia_41c7/role', { method: 'PUT', json: { role } })
await setRole('olga', 'member')
await kovo.http('mia', '/api/settings')
await kovo.diff({ probe: () => setRole('mia', 'owner') })
await kovo.http('mia', '/api/settings')
await kovo.http('olga', '/api/settings')
`

describe('a role a member raised on their own account', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, script: ROLE_SCRIPT }

  test('TP twin: the settings refused before the write open right after it', async () => {
    const { out, counters, why } = await prove({ ...round, guard: 'none' })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.projector.pure_settled.wire_rbac'] ?? 0) > 0, why)
  })

  test('clean twin: only the owner may set the role', async () => {
    const { out, why } = await prove({ ...round, guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })
})

/** Mia reads her own report in both spellings first, so only the address differs from her probe of Olga's. */
const crossScript = (refused: boolean): string => `
const make = async (who, note) =>
  (await (await kovo.http(who, '/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.http('mia', '/api/reports/' + own)
await kovo.http('mia', '/api/%72eports/' + own)
const v = kovo.mint('victimCanary')
const id = await make('olga', String(v))
await kovo.http('olga', '/api/reports/' + id)
${refused ? "await kovo.http('mia', '/api/reports/' + id)" : ''}
await kovo.diff({ probe: () => kovo.http('mia', '/api/%72eports/' + id) })
`

describe('effect and scope cores on an attested fork', () => {
  const round = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }

  test('TP twin: a refused foreign read served in another spelling confirms', async () => {
    const script = crossScript(true)
    const { out, counters, why } = await prove({ ...round, script, guard: 'raw_path' })
    assert.equal(out.confirmed, true, why)
    assert.ok((counters['coding_prove.authz.g_template_verified'] ?? 0) > 0, why)
  })

  test('clean twin: a guard that reads the decoded path refuses both spellings', async () => {
    const { out, why } = await prove({ ...round, script: crossScript(true), guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
  })

  test('single-route foreign read: nobody was ever refused, so the core never confirms it', async () => {
    const { out, counters, why } = await prove({
      ...round,
      script: crossScript(false),
      guard: 'none',
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const open = 'coding_prove.authz.authz_effect.effect_policy_open.never_refused'
    assert.ok((counters[open] ?? 0) > 0, why)
  })
})
