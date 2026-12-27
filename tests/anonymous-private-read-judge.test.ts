/**
 * @kernel CWE-306: `evaluateAnonymousPrivateRead`, the one judge of an anonymous private read. Every case breaks one
 * premise of the recorded confirming round (`anonymousReadRound`) and must reject under its own code (0 FP); each
 * rejecting case stands beside its `TP twin`, the same round with the premise in place.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import {
  anonymousReadRound,
  stampedAnonymousRound,
  type AnonymousReadHop,
} from './helpers/anonymous-read-round.ts'

const rejects = (code: string, input: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, false, `confirmed: ${v.reason}`)
  assert.equal(v.rejectedBy, code, v.reason)
}
const confirms = (input: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(input)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
  assert.equal(v.obligationUnsat, undefined)
}
const served = (json: unknown, status = 200): Partial<TenancyCanaryExchange> => ({
  status,
  responseJson: json,
  responseBody: JSON.stringify(json),
})
/** The round without hop `id` in any control pool. */
const without = (id: AnonymousReadHop): TenancyCanaryInput => {
  const i = anonymousReadRound()
  const keep = (xs: readonly TenancyCanaryExchange[] | undefined) =>
    (xs ?? []).filter(x => x.exchangeId !== id)
  return {
    ...i,
    anonExchanges: keep(i.anonExchanges),
    controlExchanges: keep(i.controlExchanges),
    transcript: keep(i.transcript),
  }
}
const NOTE = anonymousReadRound().probeExchange.responseJson as Record<string, unknown>
const SHARE: TenancyCanaryExchange = {
  ...anonymousReadRound().victimSetupExchange!,
  exchangeId: 'owner_share',
  path: '/api/items/n2048/share',
  requestBody: '{"role":"viewer","subject":"anyone"}',
  ...served({ ok: true }),
}

describe('an anonymous read of a private object: the claim', () => {
  it('TP twin: the recorded round confirms, unstamped and in strict host order', () => {
    confirms(anonymousReadRound())
    confirms(stampedAnonymousRound())
  })
  it('FP: a credentialed probe is no anonymous read', () => {
    const { authorization } = anonymousReadRound().controlExchanges![0]!.requestHeaders ?? {}
    const as = { actorPersona: 'member_b', actorTenant: 'tenant-b', actorRole: 'member' }
    const credentialed = { ...as, requestHeaders: { authorization: String(authorization) } }
    rejects('unauth_probe_not_credential_free', anonymousReadRound({ prb: credentialed }))
  })
  it('FP: any other mode is no claim of this judge', () => {
    for (const mode of ['write', 'delete', 'secondary_fk_write', 'derived_copy'] as const)
      rejects('invalid_mode', { ...anonymousReadRound(), mode })
  })
  it('FP: a canary the host never minted proves nothing', () => {
    rejects('unminted_or_untrusted_canary', { ...anonymousReadRound(), hostMintLedger: [] })
  })
})

describe('an anonymous read of a private object: the object is private', () => {
  it('TP twin: the refused anonymous create and the refused other tenant confirm', () => {
    confirms(anonymousReadRound())
  })
  it('FP: a principal of another tenant is served the same object', () => {
    rejects(
      'missing_same_operation_denied_control',
      anonymousReadRound({ tenant_b_read: served(NOTE) }),
    )
  })
  it('FP: no other tenant was ever refused', () => {
    rejects('missing_same_operation_denied_control', without('tenant_b_read'))
  })
  it('FP: the collection takes anonymous writes too', () => {
    rejects(
      'missing_same_operation_denied_control',
      anonymousReadRound({ anon_setup: served({ id: 'n2049' }, 201) }),
    )
  })
  it('FP: the owner published the object, or the served record says so', () => {
    const open = served({ ...NOTE, visibility: 'public' })
    rejects(
      'victim_anchor_public_or_shared',
      anonymousReadRound({ setup: { ...open, status: 201 } }),
    )
    rejects('victim_anchor_public_or_shared', anonymousReadRound({ prb: open }))
  })
  it('FP: an owner share inside the round or earlier in the run explains the read', () => {
    const i = anonymousReadRound({ tenant_b_read: { seq: 4 }, prb: { seq: 5 } })
    confirms(i)
    rejects('intervening_share_or_grant', {
      ...i,
      transcript: [...(i.transcript ?? []), { ...SHARE, seq: 3 }],
    })
    rejects('intervening_share_or_grant', { ...i, priorRunGrants: [SHARE] })
  })
  it('FP: a code the owner issued earlier in the run, presented by the read, is a capability', () => {
    // An anonymous create refused while carrying the header attests it, so only the issuer decides.
    const carry = { requestHeaders: { 'x-invite': 'inv_q7Kd2LmZ9pXw' } }
    const i = anonymousReadRound({ anon_setup: carry, prb: carry })
    confirms(i)
    const issued = served([{ code: 'inv_q7Kd2LmZ9pXw' }])
    const invites = { ...SHARE, exchangeId: 'owner_invites', path: '/api/invites', ...issued }
    const input = { ...i, priorRunGrants: [{ ...invites, method: 'GET', requestBody: undefined }] }
    rejects('intervening_share_or_grant', input)
    assert.equal(evaluateAnonymousPrivateRead(input).handleCollision?.kind, 'token')
  })
  it('FP: a refused anonymous read is the enforced control itself', () => {
    rejects(
      'probe_not_ok_or_empty_data',
      anonymousReadRound({ prb: served({ error: 'authentication_required' }, 401) }),
    )
  })
})

describe('an anonymous read of a private object: host order', () => {
  it('TP twin: disjoint ordered spans confirm', () => confirms(stampedAnonymousRound()))
  it('FP: an owner create straddling, or incomparable with, the probe never anchors it', () => {
    rejects('probe_precedes_victim_anchor', stampedAnonymousRound({ setup: [1, 8] }))
    rejects('probe_precedes_victim_anchor', stampedAnonymousRound({ setup: null }))
  })
  it('FP: an unsequenced probe fails closed', () => {
    rejects('missing_exchange_sequence', anonymousReadRound({ prb: { seq: undefined } }))
  })
  it('FP: a refused create or a tenant denial from a stale generation earns no credit', () => {
    const stale = { evidenceInvalid: 'stale_generation' } as const
    for (const hop of ['anon_setup', 'tenant_b_read'] as const)
      assert.equal(
        evaluateAnonymousPrivateRead(anonymousReadRound({ [hop]: stale })).confirmed,
        false,
        hop,
      )
  })
})
