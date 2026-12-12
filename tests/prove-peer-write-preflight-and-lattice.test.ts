/**
 * Rung-1 (`<5s`, `$0`) pins for the single-tenant peer topology and its reject-lattice / telemetry seams:
 *   S-N1 a single-tenant equal-rank non-elevated persona pair admits tenancy write / delete / secondary_fk_write at
 *        the static preflight (the settlement's `peerIsolation` tier), while an admin + member tenant stays refused;
 *   S-N2 `actor_not_attacker` / `same_tenant_not_cross_tenant` are never `refuted` (no lead-escrow poisoning) and their
 *        next move is an actor fix, never a pivot; the roster hint names the failed peer tier precondition;
 *   S-N4 the vault's auto-appended login email is no `v9.seed_marker.dropped` alarm; a malformed marker still is.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { peerPairTenantCountOf } from '../src/server/verify/coding-prove/prove-peer-tier-topology.ts'
import {
  lintProofScriptBeforeRun,
  tenantCountOf,
} from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
import { withTenantPersonaHint } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { seedHostMintLedgerFromGrant } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../src/server/verify/leads/refuted-reject-codes.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Persona = { id: string; tenant: string | null; role: string | null; authenticated: boolean }
const member = (id: string, tenant = 'tenant-a'): Persona => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
})
const MEMBER_PAIR: Persona[] = [member('principal_a'), member('principal_b')]
const ADMIN_MEMBER: Persona[] = [{ ...member('principal_a'), role: 'admin' }, member('principal_b')]

const WRITE_MODES = [
  ['cross_tenant_write', undefined],
  ['cross_tenant_write', 'delete'],
  ['cross_tenant_read', 'secondary_fk_write'],
] as const

const lint = (personas: Persona[], oracle: string, mode?: string) =>
  lintProofScriptBeforeRun(
    {
      oracle,
      script: `await kovo.patch('principal_b', '/api/items/1', { json: { n: 1 }, role: 'probe' })`,
      ...(mode ? { mode } : {}),
    },
    {
      routesOracle: () => true,
      oracleCapabilityStatus: () => ({ available: true as const }),
      tenantCount: tenantCountOf(personas),
      peerPairTenantCount: peerPairTenantCountOf(personas),
    },
  )

describe('S-N1: single-tenant equal-rank peer topology at the preflight', () => {
  test('peerPairTenantCountOf uses the kernel peer tier (equal ranked roles <= member, distinct, authenticated)', () => {
    assert.equal(peerPairTenantCountOf(MEMBER_PAIR), 1)
    assert.equal(peerPairTenantCountOf(ADMIN_MEMBER), 0)
    assert.equal(peerPairTenantCountOf([member('a'), member('b', 'tenant-b')]), 0)
    assert.equal(peerPairTenantCountOf([member('a'), { ...member('b'), authenticated: false }]), 0)
    assert.equal(peerPairTenantCountOf([member('a'), { ...member('b'), role: 'owner' }]), 0)
    assert.equal(peerPairTenantCountOf([member('a'), { ...member('b'), role: null }]), 0)
  })

  test('2 same-tenant members: write / delete / secondary_fk_write are admitted', () => {
    for (const [oracle, mode] of WRITE_MODES)
      assert.equal(lint(MEMBER_PAIR, oracle, mode), null, `${oracle}/${mode}`)
  })

  test('admin + member only (0 FP): still refused, naming the peer alternative', () => {
    for (const [oracle, mode] of WRITE_MODES) {
      const out = lint(ADMIN_MEMBER, oracle, mode)
      assert.equal(out?.diagnostic.code, 'topology_incompatible_oracle', `${oracle}/${mode}`)
      assert.match(out.diagnostic.observed, /no equal-rank peer pair; no request sent/)
      assert.match(out.diagnostic.expected, /same non-elevated role rank \(<= member\)/)
    }
  })

  test('the host wires the roster: a member pair is not refused on topology, admin + member is', async () => {
    const run = async (personas: Persona[]) => {
      const host = createCodingProveHost({
        ...proveHostTestPorts(),
        runId: 'test-peer-topology-preflight',
        targetOrigin: 'http://127.0.0.1:9',
        personas,
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
      })
      return host.runProofScript({
        oracle: 'cross_tenant_write',
        script: `await kovo.patch('principal_b', '/api/items/1', { json: { n: 1 }, role: 'probe' })`,
      })
    }
    assert.notEqual((await run(MEMBER_PAIR)).reasonCode, 'topology_incompatible_oracle')
    assert.equal((await run(ADMIN_MEMBER)).reasonCode, 'topology_incompatible_oracle')
  })
})

describe('S-N2: actor preconditions never refute or pivot', () => {
  test('lattice: same_tenant_not_cross_tenant -> premise_gap, actor_not_attacker -> taxonomy_unclassified', () => {
    assert.equal(classifyKernelRejectCode('same_tenant_not_cross_tenant'), 'premise_gap')
    assert.equal(classifyKernelRejectCode('actor_not_attacker'), 'taxonomy_unclassified')
    for (const code of ['same_tenant_not_cross_tenant', 'actor_not_attacker']) {
      assert.equal(Object.hasOwn(REFUTED_KERNEL_REJECT_CODES, code), false, code)
      assert.equal(isKernelRefutation(code), false, code)
    }
  })

  test('next move is an evidence gap on any probe status, never target_refuted or a pivot', () => {
    for (const reasonCode of ['same_tenant_not_cross_tenant', 'actor_not_attacker'])
      for (const status of [200, 403, 500]) {
        const next = proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: { status } })
        assert.equal(next.category, 'evidence_gap', `${reasonCode}@${status}`)
        assert.doesNotMatch(next.line, /pivot|refuted/)
      }
  })

  test('the roster hint names the exact failed peer tier precondition', () => {
    const rejected = {
      confirmed: false,
      reasonCode: 'same_tenant_not_cross_tenant',
      hint: 'kernel',
    }
    const probeAs = (actorPersona: string, actorRole: string | null) => [
      {
        roleTag: 'probe',
        actorPersona,
        actorTenant: 'tenant-a',
        actorRole,
        credentialFingerprint: 'fp',
      },
    ]
    const hintOf = (personas: Persona[], persona: string, role: string | null) =>
      withTenantPersonaHint(rejected, probeAs(persona, role), personas).hint ?? ''
    assert.match(
      hintOf(ADMIN_MEMBER, 'principal_a', 'admin'),
      /failed=probe_role_elevated_or_unranked/,
    )
    assert.match(
      hintOf(ADMIN_MEMBER, 'principal_b', 'member'),
      /failed=no_equal_rank_peer .*sameTenantPersonas=\[principal_a role=admin\]/,
    )
    assert.match(
      hintOf(MEMBER_PAIR, 'principal_b', 'member'),
      /failed=peer_seed_or_anchor .*equalRankPeers=\[principal_a\]/,
    )
    const other = withTenantPersonaHint(
      { ...rejected, reasonCode: 'probe_not_ok' },
      [],
      MEMBER_PAIR,
    )
    assert.doesNotMatch(other.hint ?? '', /peer tier \(/)
  })
})

describe('S-N4: login email canary is no seed-marker drop alarm', () => {
  const SEED = 'kovo_tc_Q7mZ2xK9pL4vR8nT3wY6bJ1c'
  const persona = (markers: string[], email: string | null): ResolvedPersona =>
    ({
      id: 'persona-victim',
      handle: 'victim',
      roleLabel: 'member:tenant-a',
      tenantRef: 'tenant-a',
      originAllowlist: ['http://127.0.0.1:9'],
      authKind: email === null ? 'header' : 'login',
      headerName: email === null ? 'X-Custom-Session' : null,
      secret: 'secret',
      canaryMarkers: markers,
      ...(email === null ? {} : { loginConfig: { email } }),
    }) as ResolvedPersona
  const ledgerOf = (p: ResolvedPersona) => seedHostMintLedgerFromGrant(new Map([['victim', p]]))

  test('the persona own login email (any case) is skipped silently and never minted', () => {
    const { mints, dropped } = ledgerOf(
      persona([SEED, 'Victim@Example.test'], 'victim@example.test'),
    )
    assert.deepEqual(dropped, [])
    assert.deepEqual(
      mints.map(m => m.canary),
      [SEED],
    )
  })

  test('a malformed non-email marker still drops (and an email of no login persona too)', () => {
    assert.deepEqual(ledgerOf(persona([SEED, 'seed-note-1'], 'victim@example.test')).dropped, [
      { persona: 'victim', reason: 'seed_marker_not_host_minted' },
    ])
    assert.deepEqual(ledgerOf(persona([SEED, 'victim@example.test'], null)).dropped, [
      { persona: 'victim', reason: 'seed_marker_not_host_minted' },
    ])
  })
})
