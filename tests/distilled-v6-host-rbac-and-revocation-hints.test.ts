/**
 * Rung-1 (<5s, $0) pins for two zero-kernel persona / revocation host hints:
 *   2. the `same_tenant` ranked preamble pairs `a` with the tier directly below it, never the lowest-ranked persona;
 *   4. `/kovo-sdk/oracles/temporal_revocation.md` renders each mode's roles + role layout, and a replay arm that is
 *      not the baseline's exact request + credential is a script-shape miss (never a target refutation).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

describe('2. same_tenant ranked preamble picks the tier directly below the privileged persona', () => {
  const pairOf = (personas: readonly object[]): string => {
    const run = new Function(
      'kovo',
      `${personaPreamble('same_tenant')}\nreturn a.id + '>' + b.id`,
    ) as (k: { personas: readonly object[] }) => string
    return run({ personas })
  }
  const p = (id: string, rank: number, tenant = 'tenant-a') => ({
    id,
    rank,
    tenant,
    authenticated: true,
  })

  it('3-tier tenant: admin > member (never the lowest-ranked viewer), in any array order', () => {
    const tiers = [p('viewer_p', 0), p('member_p', 1), p('admin_p', 3)]
    assert.equal(pairOf(tiers), 'admin_p>member_p')
    assert.equal(pairOf([...tiers].reverse()), 'admin_p>member_p')
  })

  it('2-tier tenant still pairs admin > member; another tenant never joins the pair', () => {
    assert.equal(
      pairOf([p('member_p', 1), p('admin_p', 3), p('other_member', 2, 'tenant-b')]),
      'admin_p>member_p',
    )
  })
})

describe('4. temporal_revocation oracle doc role layout + non-refuting replay binding mismatch', () => {
  it('oracles/temporal_revocation.md renders every v8 mode with roles and the same_surface_reuse role layout', () => {
    const text = KOVO_SDK_DOCS['oracles/temporal_revocation.md']!()
    assert.match(text, /## Mode `same_surface_reuse` .*\n\n- recipe: .*roles baselineAuthRead/)
    assert.match(text, /## Mode `revoked_credential_reuse`/)
    assert.match(text, /\/\/ observe runs before and after the logout: the read to replay first, /)
    assert.match(text, /\n {2}params: \{ revocationKind: 'logout' \},\n/)
    assert.doesNotMatch(text, /no script-mode role contract/)
  })

  it('replay_credential_binding_mismatch is a suppliable script-shape miss, never refuted', () => {
    assert.equal(classifyKernelRejectCode('replay_credential_binding_mismatch'), 'flash_suppliable')
    assert.equal(classifyKernelRejectCode('replay_denied_revocation_enforced'), 'refuted')
  })
})
