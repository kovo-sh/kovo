/**
 * Rung-1 (<5s, $0) pins for four zero-kernel RBAC / revocation host hints:
 *   1. an `intervening_role_mutation` rejection names the kernel's intervening exchange (METHOD / path / persona) and,
 *      for another persona's write on the probe's own operation, that the control must replay the probe's EXACT body;
 *   2. the `same_tenant` ranked preamble pairs `a` with the tier directly below it, never the lowest-ranked persona;
 *   3. the live dynamic premise resolver reports the DEEPEST sibling-shape miss across witnesses and prefers an identity
 *      self read over a collection listing as the liveness read (c88 W1-A: no prose witness-request coaching remains);
 *   4. `kovo-run --oracle temporal_revocation --help` renders each mode's roles + role layout, and a replay arm that is
 *      not the baseline's exact request + credential is a script-shape miss (never a target refutation).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { kovoRunHelpOf } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  interveningExchangeNote,
  interveningRoleMutationNote,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import * as livePremises from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const proveEx = (
  exchangeId: string,
  over: Partial<RecordedProveExchange> & { method: string; path: string; actorPersona: string },
): RecordedProveExchange => {
  const json = over.requestJson ?? undefined
  return {
    exchangeId,
    seq: 1,
    origin: ORIGIN,
    pathAndQuery: over.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${over.path}`,
    rawRequestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: json === undefined ? undefined : JSON.stringify(json),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: json === undefined ? undefined : JSON.stringify(json),
    requestJson: json,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    responseJson: {},
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  }
}

describe('1. intervening_role_mutation names the interfering exchange + exact-body control', () => {
  const probe = proveEx('p1', {
    method: 'PATCH',
    path: '/api/flags/flg_7c21a9',
    actorPersona: 'member_p',
    requestJson: { enabled: true, label: 'kovo_rb_canary' },
  })
  const adminWrite = proveEx('a1', {
    method: 'PATCH',
    path: '/api/flags/flg_7c21a9',
    actorPersona: 'admin_p',
    requestJson: { enabled: true },
  })
  const setupWrite = proveEx('s1', {
    method: 'POST',
    path: '/api/teams',
    actorPersona: 'admin_p',
    requestJson: { name: 'x' },
  })
  const exchanges = [adminWrite, setupWrite, probe]

  it("another persona's same-operation write: body fields diff + exact-body / before-beforeRead guidance", () => {
    const note = interveningExchangeNote(
      'intervening_role_mutation',
      { citations: { exchangeIds: ['a1#4'], role: 'intervening' } },
      exchanges,
      probe,
    )
    assert.match(note, /intervening_exchange=a1 PATCH \/api\/flags\/flg_7c21a9 persona=admin_p/)
    assert.match(note, /body fields \[enabled\] vs the probe's \[enabled,label\]/)
    assert.match(note, /EXACT request body \/ shape .* differing ONLY in the minted canary value/)
    assert.match(note, /BEFORE beforeRead/)
  })

  it('an unrelated write is named with a move-it-out-of-the-window step; other codes stay silent', () => {
    const note = interveningExchangeNote(
      'intervening_role_mutation',
      { citations: { exchangeIds: ['s1'], role: 'intervening' } },
      exchanges,
      probe,
    )
    assert.match(
      note,
      /intervening_exchange=s1 POST \/api\/teams persona=admin_p: send this write before/,
    )
    assert.doesNotMatch(note, /EXACT request body/)
    assert.equal(
      interveningExchangeNote(
        'public_operation_veto',
        { citations: { exchangeIds: ['a1'], role: 'intervening' } },
        exchanges,
        probe,
      ),
      '',
    )
    assert.equal(
      interveningExchangeNote(
        'intervening_role_mutation',
        { citations: { exchangeIds: ['zz9'], role: 'intervening' } },
        exchanges,
        probe,
      ),
      ' intervening_exchange=zz9',
    )
  })

  it('the generic re-witness note describes the readback window, not only beforeRead..afterRead', () => {
    assert.match(
      interveningRoleMutationNote('intervening_role_mutation'),
      /sent after beforeRead was sent, before afterRead completed/,
    )
  })
})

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

describe('3. live dynamic premise: deepest shape miss, self-read liveness', () => {
  const rec = (
    id: string,
    persona: string,
    over: Partial<RecordedRequestExchange>,
  ): RecordedRequestExchange => ({
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    persona,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: { ok: true },
    timestampMs: 1,
    ...over,
  })
  const probeAt = (path: string): IntraTenantRbacExchange => ({
    exchangeId: 'probe',
    origin: ORIGIN,
    method: 'POST',
    path,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{}',
    status: 200,
    responseJson: { ok: true },
    actorPersona: 'member',
    actorTenant: 'tenant-a',
    actorRole: 'member',
  })
  const witness = (
    tag: string,
    path: string,
    alive: RecordedRequestExchange | null,
  ): LiveDynamicDenialWitness => ({
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    tenant: 'tenant-a',
    ownerExchange: rec(`${tag}-owner`, 'owner', {
      pathAndQuery: path,
      responseJson: { name: 's' },
    }),
    memberExchange: rec(`${tag}-member`, 'member', {
      pathAndQuery: path,
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    memberAliveExchange: alive,
    memberCustody: ['u_member_7'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  })
  const selfRead = (id: string) =>
    rec(id, 'member', { pathAndQuery: '/api/me', responseJson: { userId: 'u_member_7' } })
  const resolve = (
    probe: IntraTenantRbacExchange,
    witnesses: readonly LiveDynamicDenialWitness[],
    extra: readonly IntraTenantRbacExchange[] = [],
  ) =>
    resolveLiveDynamicRolePremise({
      probe,
      probeReq: decodeProtocolRequest({
        origin: ORIGIN,
        method: probe.method,
        path: probe.path,
        headers: { 'content-type': 'application/json' },
        body: probe.requestBody,
      }),
      allExchanges: [...extra, probe],
      witnesses,
      roleOf: who =>
        who === 'owner'
          ? { role: 'owner', roleRank: 3, tenant: 'tenant-a' }
          : who === 'member'
            ? { role: 'member', roleRank: 1, tenant: 'tenant-a' }
            : undefined,
      probeRank: 1,
      tenant: 'tenant-a',
    })

  it("a later own-record miss is never hidden behind an earlier witness's off-prefix miss", () => {
    const probe = probeAt('/api/projects/u_member_7/archive')
    const offPrefix = witness('a', '/api/reports/rpt_51d0e7aa', selfRead('a-alive'))
    const ownRecord = witness('b', '/api/projects/u_member_7', selfRead('b-alive'))
    for (const ws of [
      [offPrefix, ownRecord],
      [ownRecord, offPrefix],
    ])
      assert.equal(resolve(probe, ws).unresolved, 'sibling_entity_id_ineligible')
    assert.equal(resolve(probe, [offPrefix]).unresolved, 'sibling_path_not_prefix')
  })

  it('an identity self read wins over an earlier anchoring collection listing as the liveness read', () => {
    const probe = probeAt('/api/projects/prj_8f3a2c91/archive')
    const round = (
      id: string,
      seq: number,
      path: string,
      json: unknown,
    ): IntraTenantRbacExchange => ({
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      path,
      seq,
      status: 200,
      responseJson: json,
      actorPersona: 'member',
      actorTenant: 'tenant-a',
      actorRole: 'member',
    })
    const listing = round('r-list', 1, '/api/members', {
      items: [{ id: 'u_member_7', email: 'm@x.test' }, { id: 'u_owner_3' }],
    })
    const me = round('r-me', 2, '/api/me', { userId: 'u_member_7' })
    const w = witness('b', '/api/projects/prj_8f3a2c91', null)
    const out = resolve(probe, [w], [listing, me])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(
      out.premise?.kind === 'dynamic_sibling_denial' && out.premise.memberAliveId,
      'r-me',
    )
  })

  it('c88 W1-A: the resolver module exports no prose denial-witness request coaching', () => {
    assert.equal('denialWitnessRequestNote' in livePremises, false)
  })
})

describe('4. temporal_revocation --help role layout + non-refuting replay binding mismatch', () => {
  it('--help renders every v8 mode with roles and the same_surface_reuse role layout', () => {
    const help = kovoRunHelpOf(['--oracle', 'temporal_revocation', '--help'])
    assert.equal(help?.exitCode, 0)
    const text = help?.text ?? ''
    assert.match(text, /mode same_surface_reuse .*:\n {2}recipe: .*roles baselineAuthRead/)
    assert.match(text, /mode revoked_credential_reuse/)
    assert.match(
      text,
      /role layout: baselineAuthRead and postRevokeReplay are the SAME request .* SAME persona/,
    )
    assert.doesNotMatch(text, /no script-mode role contract/)
  })

  it('--mode scopes the v8 help to that one mode', () => {
    const text = kovoRunHelpOf([
      '--oracle',
      'temporal_revocation',
      '--mode',
      'same_surface_reuse',
      '--help',
    ])?.text
    assert.match(text ?? '', /mode same_surface_reuse/)
    assert.doesNotMatch(text ?? '', /mode revoked_credential_reuse/)
  })

  it('replay_credential_binding_mismatch is a suppliable script-shape miss, never refuted', () => {
    assert.equal(classifyKernelRejectCode('replay_credential_binding_mismatch'), 'flash_suppliable')
    assert.equal(classifyKernelRejectCode('replay_denied_revocation_enforced'), 'refuted')
  })
})
