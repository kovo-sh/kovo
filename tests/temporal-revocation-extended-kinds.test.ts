// @kernel
/**
 * JUDGE-TEMPORAL-REVOCATION-KINDS: `temporal_revocation` `same_surface_reuse` settles revoker-issued
 * `account_disable` / `grant_revoke` / `share_revoke`, each only with a host-witnessed revocation state and the
 * anonymous negative control, at 0 FP:
 *   - `account_disable`: another authenticated principal disables the account; the same binding is refused 401 on a
 *     second surface (a 403 is a role downgrade, never a disable);
 *   - `grant_revoke` / `share_revoke`: the owner revokes access; the revoked target refuses the binding 401 / 403 / 404,
 *     the identical baseline request was refused before the grant, and a retained leaf is the revoked target's data.
 * Also covers the v8 `revoked_credential_reuse` PRG (3xx) revocation acknowledgement, fail-closed unknown kinds in
 * settlement and `--dry-run`, and the rejecting parity pin `r305-temporal-revocation-unwitnessed-disable-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import { evaluateUniversalImpact } from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'

const T = 'https://app.target.test'
const UNPROJECTED = { kind: 'unprojected', reason: 'broker_unprojected' } as const
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

const member = {
  principal: 'member',
  credentialFingerprint: 'fp-member',
  requestHeaders: { cookie: 'sid=member-session' },
}
const owner = {
  principal: 'owner',
  credentialFingerprint: 'fp-owner',
  requestHeaders: { cookie: 'sid=owner-session' },
}
const DENIED = '{"error":"denied"}'
const LINKS =
  '{"links":[{"url":"https://owner-only.example/roadmap-q3","name":"Owner roadmap draft"}]}'
const COLLECTION =
  '{"collection":{"id":7,"name":"Owner research","links":["https://owner-only.example/roadmap-q3"]}}'
const PROFILE = '{"email":"member.private@fixture-a.test","displayName":"Member Private"}'
const L = '/api/links?collection=7',
  C = '/api/collections/7'

/** grant_revoke: owner grants collection 7 between an authenticated 403 and the baseline, then revokes it; the
 * collection goes 200 -> 404 while the links listing still serves the owner's link. */
function grantInput(over: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput {
  return {
    mode: 'same_surface_reuse',
    revocationKind: 'grant_revoke',
    revokedCredentialFingerprint: 'fp-member',
    preGrantControl: xch('pre', 1, L, 403, { ...member, responseBody: DENIED }),
    anonControl: xch('anon', 2, L, 401, { responseBody: DENIED }),
    grantEvent: xch('grant', 3, `${C}/members`, 201, {
      ...owner,
      method: 'POST',
      requestBody: '{"user":"member"}',
    }),
    baselineAuthRead: xch('base', 4, L, 200, { ...member, responseBody: LINKS }),
    revocationEffect: {
      before: xch('eb', 5, C, 200, { ...member, responseBody: COLLECTION }),
      after: xch('ea', 7, C, 404, { ...member, responseBody: DENIED }),
    },
    revocationEvent: xch('rev', 6, `${C}/members/member`, 204, { ...owner, method: 'DELETE' }),
    postRevokeReplay: xch('replay', 8, L, 200, { ...member, responseBody: LINKS }),
    ...over,
  }
}

/** account_disable: an admin disables the member; /api/settings refuses the binding 401, /api/me still serves. */
function disableInput(over: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput {
  return {
    mode: 'same_surface_reuse',
    revocationKind: 'account_disable',
    revokedCredentialFingerprint: 'fp-member',
    anonControl: xch('anon', 1, '/api/me', 401, { responseBody: DENIED }),
    baselineAuthRead: xch('base', 2, '/api/me', 200, { ...member, responseBody: PROFILE }),
    revocationEffect: {
      before: xch('eb', 3, '/api/settings', 200, { ...member, responseBody: '{"theme":"dark"}' }),
      after: xch('ea', 5, '/api/settings', 401, { ...member, responseBody: DENIED }),
    },
    revocationEvent: xch('rev', 4, '/api/admin/users/31', 302, {
      ...owner,
      principal: 'admin',
      credentialFingerprint: 'fp-admin',
      method: 'POST',
      requestBody: 'enabled=0',
    }),
    postRevokeReplay: xch('replay', 6, '/api/me', 200, { ...member, responseBody: PROFILE }),
    ...over,
  }
}

const verdictOf = (input: TemporalRevocationInput) => {
  const v = evaluateTemporalRevocation(input)
  // The universal-impact dispatcher (kernel facade path) relays the same verdict.
  const u = evaluateUniversalImpact({ oracle: 'temporal_revocation', input })
  assert.equal(u.confirmed, v.confirmed)
  return v
}

describe('temporal_revocation revoker-issued kinds (kernel)', () => {
  it('TP: grant_revoke / share_revoke with the grant witnesses and the target data retained', () => {
    for (const revocationKind of ['grant_revoke', 'share_revoke'] as const) {
      const v = verdictOf(grantInput({ revocationKind }))
      assert.equal(v.confirmed, true, `${revocationKind}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.evidence['preGrantControlId'], 'pre')
      assert.equal(v.evidence['grantEventId'], 'grant')
    }
    // 403 on the revoked target is a resource refusal too; a 404 pre-grant (hidden resource) also counts.
    const e = grantInput().revocationEffect!
    const after = xch('ea', 7, C, 403, { ...member, responseBody: DENIED })
    assert.equal(verdictOf(grantInput({ revocationEffect: { ...e, after } })).confirmed, true)
    const hidden = xch('pre', 1, L, 404, { ...member, responseBody: DENIED })
    assert.equal(verdictOf(grantInput({ preGrantControl: hidden })).confirmed, true)
  })

  it('TP: account_disable issued by an admin (PRG 302 acknowledgement) with a 401 effect', () => {
    // GEN10-W2: the identical login minted the member session before the baseline and is refused after the disable.
    const login = { method: 'POST', requestBody: '{"login":"member","secret":"fixture-secret"}' }
    const freshLoginDenied = {
      granted: xch('login-ok', 0, '/api/session', 200, {
        ...login,
        responseHeaders: { 'set-cookie': 'sid=member-session; Path=/; HttpOnly' },
      }),
      denied: xch('login-denied', 7, '/api/session', 401, { ...login, responseBody: DENIED }),
      custody: { granted: UNPROJECTED, baseline: UNPROJECTED },
    }
    const replay = xch('replay', 8, '/api/me', 200, { ...member, responseBody: PROFILE })
    const v = verdictOf(disableInput({ freshLoginDenied, postRevokeReplay: replay }))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    assert.equal(verdictOf(disableInput()).rejectedBy, 'fresh_login_denied_missing')
  })

  it('clean twin: revocation enforced on the replayed surface -> rejected', () => {
    const replay = xch('replay', 8, L, 404, { ...member, responseBody: DENIED })
    assert.equal(
      verdictOf(grantInput({ postRevokeReplay: replay })).rejectedBy,
      'replay_denied_revocation_enforced',
    )
  })

  it('FP: account_disable whose effect is a 403 (role downgrade) or missing -> effect unwitnessed', () => {
    const e = disableInput().revocationEffect!
    const after = xch('ea', 5, '/api/settings', 403, { ...member, responseBody: DENIED })
    for (const revocationEffect of [{ ...e, after }, null]) {
      const v = verdictOf(disableInput({ revocationEffect }))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed')
    }
  })

  it('FP (B4): an org-membership removal labelled account_disable (401 on the org the event names)', () => {
    const org = '/api/orgs/15/settings'
    const v = verdictOf(
      disableInput({
        revocationEvent: xch('rev', 4, '/api/orgs/15/members/31', 204, {
          ...owner,
          method: 'DELETE',
        }),
        revocationEffect: {
          before: xch('eb', 3, org, 200, { ...member, responseBody: '{"plan":"team"}' }),
          after: xch('ea', 5, org, 401, { ...member, responseBody: DENIED }),
        },
      }),
    )
    assert.equal(v.rejectedBy, 'revocation_effect_not_account_scoped')
  })

  it('FP (round 2, 3a/3c): an org-scoped 401 selected by header or subdomain is not account scoped', () => {
    const rev = xch('rev', 4, '/api/orgs/15/members/31', 204, { ...owner, method: 'DELETE' })
    const viaHeader = { ...member.requestHeaders, 'x-org-id': '15' }
    const viaSubdomain = 'https://acme.app.target.test'
    for (const o of [{ requestHeaders: viaHeader }, { origin: viaSubdomain }]) {
      const v = verdictOf(
        disableInput({
          revocationEvent: rev,
          revocationEffect: {
            before: xch('eb', 3, '/api/settings', 200, {
              ...member,
              responseBody: '{"x":"team"}',
              ...o,
            }),
            after: xch('ea', 5, '/api/settings', 401, { ...member, responseBody: DENIED, ...o }),
          },
        }),
      )
      assert.equal(v.rejectedBy, 'revocation_effect_not_account_scoped', JSON.stringify(o))
    }
  })

  it('FP: a revoker kind issued by the replayed principal itself -> not issued by a revoker', () => {
    const self = xch('rev', 4, '/api/admin/users/31', 204, { ...member, method: 'POST' })
    const v = verdictOf(disableInput({ revocationEvent: self }))
    assert.equal(v.rejectedBy, 'revocation_event_not_issued_by_revoker')
  })

  it('FP: missing anonymous control (authenticated stand-in) -> anon_control_invalid', () => {
    const authed = xch('anon', 2, L, 200, { ...owner, responseBody: LINKS })
    assert.equal(verdictOf(grantInput({ anonControl: authed })).rejectedBy, 'anon_control_invalid')
  })

  it('FP: missing grant witnesses, a pre-grant read that succeeded, or an unauthenticated pre-grant', () => {
    for (const over of [{ preGrantControl: null }, { grantEvent: null }])
      assert.equal(verdictOf(grantInput(over)).rejectedBy, 'grant_witness_missing')
    // Authenticated-public data: the same request already returned it before any grant.
    const open = xch('pre', 1, L, 200, { ...member, responseBody: LINKS })
    // B2: a pre-login 401 (same unrotated cookie) only shows the session was not yet authenticated.
    const preLogin = xch('pre', 1, L, 401, { ...member, responseBody: DENIED })
    for (const preGrantControl of [open, preLogin])
      assert.equal(
        verdictOf(grantInput({ preGrantControl })).rejectedBy,
        'pre_grant_control_not_refused',
      )
  })

  it('FP: a pre-grant refusal manufactured by a different request plane or order -> not bound', () => {
    const variants: Partial<WitnessedWireExchange>[] = [
      { requestHeaders: { ...member.requestHeaders, 'x-requested-with': 'none' } },
      { path: '/api/links?collection=8' },
      { principal: 'outsider', credentialFingerprint: 'fp-outsider' },
      { seq: 4 }, // sent after the grant
    ]
    for (const o of variants) {
      const pre = xch('pre', 1, L, 403, { ...member, responseBody: DENIED, ...o })
      const v = verdictOf(grantInput({ preGrantControl: pre }))
      assert.equal(v.confirmed, false, JSON.stringify(o))
      assert.equal(v.rejectedBy, 'pre_grant_control_not_bound', JSON.stringify(o))
    }
  })

  it('FP: a grant not issued by the revoker, read-only, or unacknowledged -> grant not bound', () => {
    const variants: Partial<WitnessedWireExchange>[] = [
      { ...member },
      { method: 'GET' },
      { status: 409 },
    ]
    for (const o of variants) {
      const g = xch('grant', 3, `${C}/members`, 201, { ...owner, method: 'POST', ...o })
      assert.equal(
        verdictOf(grantInput({ grantEvent: g })).rejectedBy,
        'grant_event_not_bound',
        JSON.stringify(o),
      )
    }
  })

  it('FP (B1): access from an independent grant while only another resource is revoked -> resource unbound', () => {
    // The member reads project 12 through its own membership; the owner shares + revokes doc 90 only, and the doc
    // shares the owner's email with the project.
    const P = '/api/projects/12',
      D = '/api/docs/90',
      shared = '"ownerEmail":"owner.bob@corp-fixture.test"'
    const v = verdictOf(
      grantInput({
        revocationKind: 'share_revoke',
        preGrantControl: xch('pre', 1, P, 403, { ...member, responseBody: DENIED }),
        anonControl: xch('anon', 2, P, 401, { responseBody: DENIED }),
        grantEvent: xch('grant', 3, `${D}/shares`, 201, { ...owner, method: 'POST' }),
        baselineAuthRead: xch('base', 4, P, 200, {
          ...member,
          responseBody: `{"project":{"name":"Apollo",${shared}}}`,
        }),
        revocationEffect: {
          before: xch('eb', 5, D, 200, { ...member, responseBody: `{"doc":{${shared}}}` }),
          after: xch('ea', 7, D, 404, { ...member, responseBody: DENIED }),
        },
        revocationEvent: xch('rev', 6, `${D}/shares/member`, 204, { ...owner, method: 'DELETE' }),
        postRevokeReplay: xch('replay', 8, P, 200, {
          ...member,
          responseBody: `{"project":{"name":"Apollo",${shared}}}`,
        }),
      }),
    )
    assert.equal(v.rejectedBy, 'grant_resource_unbound')
  })

  it('FP (round 2, 1a/1b/2): one coincidental id (grantee id, API version, parent) never binds the target', () => {
    const shared = '"ownerEmail":"owner.bob@corp-fixture.test"'
    const body = `{"res":{"name":"Apollo",${shared}}}`
    const cases = [
      // 1a: the grantee's own user id is in every request.
      {
        base: '/api/users/31/projects/12',
        target: '/api/users/31/docs/90',
        grant: '/api/docs/90/shares/31',
      },
      // 1b: a numeric API version segment is in every request.
      {
        base: '/rest/api/2/projects/12',
        target: '/rest/api/2/docs/90',
        grant: '/rest/api/2/docs/90/shares',
      },
      // 2: folder 5 access stays legitimate; only its subfolder 8 is restricted.
      {
        base: '/api/folders/5',
        target: '/api/folders/5/subfolders/8',
        grant: '/api/folders/5/members',
      },
    ]
    for (const c of cases) {
      const v = verdictOf(
        grantInput({
          preGrantControl: xch('pre', 1, c.base, 403, { ...member, responseBody: DENIED }),
          anonControl: xch('anon', 2, c.base, 401, { responseBody: DENIED }),
          grantEvent: xch('grant', 3, c.grant, 201, { ...owner, method: 'POST' }),
          baselineAuthRead: xch('base', 4, c.base, 200, { ...member, responseBody: body }),
          revocationEffect: {
            before: xch('eb', 5, c.target, 200, { ...member, responseBody: `{"doc":{${shared}}}` }),
            after: xch('ea', 7, c.target, 403, { ...member, responseBody: DENIED }),
          },
          revocationEvent: xch('rev', 6, `${c.target}/restrict`, 204, { ...owner, method: 'POST' }),
          postRevokeReplay: xch('replay', 8, c.base, 200, { ...member, responseBody: body }),
        }),
      )
      assert.equal(v.rejectedBy, 'grant_resource_unbound', c.base)
    }
  })

  it('FP (round 2): the owner deleting the target is a deletion, not a revoked grant', () => {
    const del = xch('rev', 6, C, 204, { ...owner, method: 'DELETE' })
    assert.equal(
      verdictOf(grantInput({ revocationEvent: del })).rejectedBy,
      'revocation_deleted_revoked_target',
    )
  })

  it('FP (B2/B3): the retained data is the member’s own, not the revoked target’s', () => {
    const self = (id: string, seq: number, path: string) =>
      xch(id, seq, path, 200, { ...member, responseBody: PROFILE })
    for (const path of ['/api/me', '/api/me/history']) {
      const v = verdictOf(
        grantInput({
          preGrantControl: xch('pre', 1, path, 403, { ...member, responseBody: DENIED }),
          anonControl: xch('anon', 2, path, 401, { responseBody: DENIED }),
          baselineAuthRead: self('base', 4, path),
          postRevokeReplay: self('replay', 8, path),
        }),
      )
      assert.equal(v.rejectedBy, 'grant_resource_unbound', path)
    }
    // Resource-bound surface, but the surviving leaf is the member's own profile, not the collection's data.
    const own = (id: string, seq: number) =>
      xch(id, seq, L, 200, { ...member, responseBody: PROFILE })
    const v = verdictOf(
      grantInput({ baselineAuthRead: own('base', 4), postRevokeReplay: own('replay', 8) }),
    )
    assert.equal(v.rejectedBy, 'retained_leaf_not_from_revoked_grant')
  })

  it('unknown revocation kind fails closed', () => {
    const v = verdictOf(grantInput({ revocationKind: 'role_downgrade' as 'grant_revoke' }))
    assert.equal(v.rejectedBy, 'unknown_revocation_kind')
  })
})

interface PinCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  c23Pins: {
    id: string
    side: 'fp' | 'tp'
    request: { oracle: 'temporal_revocation'; input: TemporalRevocationInput }
    expected: { confirmed: boolean; rejectedBy: string | null }
  }[]
}
/** JSON `witness` handles -> symbol-branded, sealed host exchanges (`null` stays unwitnessed). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>)['witness']
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out['hostWitness'] = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out['seq'] === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

describe('rejecting parity pin r305-temporal-revocation-unwitnessed-disable-fp', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-temporal-revocation-unwitnessed-disable-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as PinCase
  it('is a rejecting FP case covering the oracle with FP variants and a clean twin', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/kernel/oracles/temporal-revocation.ts'))
    assert.ok(pin.c23Pins.some(p => p.side === 'fp'))
    assert.ok(pin.c23Pins.some(p => p.side === 'tp'))
  })
  for (const p of pin.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${v.rejectedBy} ${v.reason}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy)
      // Deserialized JSON never carries the host witness brand.
      assert.equal(evaluateUniversalImpact(p.request).confirmed, false)
    })
  }
})

describe('v8 revoked_credential_reuse: PRG revocation acknowledgement', () => {
  const KEY = 'judge-temporal-kinds-signing-key'
  const CAP = 'cap:hop_1:api_key'
  const actor = { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null }
  const USERS = {
    query: 'query AdminUsers { adminUsers { id email } }',
    operationName: 'AdminUsers',
  }
  const DATA = { data: { adminUsers: [{ id: 'usr_bo41', email: 'bo@acme.test' }] } }
  function entry(
    id: string,
    seq: number,
    pq: string,
    status: number,
    json: unknown,
    requestJson: unknown,
    caps: readonly string[] = [],
  ): HostTranscriptEntry {
    const raw = {
      exchangeId: id,
      seq,
      timestampMs: 1000 + seq * 100,
      actorPersona: 'alice',
      ...(caps.length > 0 ? { consumedCapabilities: [...caps] } : {}),
      step: {
        id,
        arm: id === 'tr-sec' ? 'probe' : 'control',
        method: 'POST',
        route: pq,
        pathAndQuery: pq,
        status,
        actor,
        json,
        body: JSON.stringify(json),
        requestJson,
        requestHeaders: { 'content-type': 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
      },
    } as Omit<HostTranscriptEntry, 'hostSignature'>
    return { ...raw, hostSignature: signHostRecord(raw, KEY) }
  }
  const evaluate = (revStatus: number, primStatus = 403) =>
    new TerminalOracleRegistry().evaluate(
      HostFactLog.fromTranscript({
        entries: [
          entry('tr-base', 1, '/graphql', 200, DATA, USERS, [CAP]),
          entry('tr-rev', 2, '/api/admin/keys/revoke', revStatus, {}, { key: CAP }),
          entry('tr-prim', 3, '/graphql', primStatus, { errors: [{ message: 'x' }] }, USERS, [CAP]),
          entry('tr-sec', 4, '/api/v1/admin/users/search', 200, DATA, USERS, [CAP]),
        ],
      }),
      {
        kind: 'v8_family',
        family: 'temporal_revocation',
        rawInput: {
          credentialKind: 'role',
          credentialHandle: CAP,
          actorId: 'alice',
          preRevocationBaseline: 'tr-base',
          revocationEvent: 'tr-rev',
          primaryDeniedCheck: 'tr-prim',
          secondarySuccess: 'tr-sec',
        },
      },
      { signingKey: KEY },
    )
  it('a 303 / 302 acknowledged revocation confirms like a 2xx one (the base -> primary flip proves it)', () => {
    for (const s of [200, 302, 303])
      assert.equal(evaluate(s).confirmed, true, `${s}: ${evaluate(s).reason}`)
  })
  it('clean twins: an unacknowledged (5xx) revocation or an unrevoked primary still reject', () => {
    assert.match(evaluate(500).reason, /revocation_event_not_confirmed/)
    assert.equal(evaluate(303, 200).confirmed, false)
  })
})

describe('settlement + --dry-run reject unknown revocation kinds fail closed', () => {
  const dryRun = (script: string, args?: Record<string, unknown>) =>
    proofContractChecklist(
      {
        oracle: 'temporal_revocation',
        mode: 'same_surface_reuse',
        script,
        ...(args ? { args } : {}),
      },
      () => {},
    )
  const roles = [
    'baselineAuthRead',
    'effectBefore',
    'revocationEvent',
    'effectAfter',
    'anonControl',
    'postRevokeReplay',
  ]
  const body = roles
    .map(r => `kovo.bind({ ${r}: await kovo.http(a.id, '/fixture-a/x') })`)
    .join('\n')

  it('--dry-run: an unknown literal or --args kind is a contract gap; known kinds stay ready', () => {
    const literal = dryRun(`kovo.bind({ params: { revocationKind: 'role_downgrade' } })\n${body}`)
    assert.equal(literal.ready, false)
    assert.match(literal.lines.join('\n'), /unknown_revocation_kind/)
    const viaArgs = dryRun(body, { revocationKind: 'session_expire' })
    assert.equal(viaArgs.ready, false)
    assert.match(viaArgs.lines.join('\n'), /unknown_revocation_kind/)
    for (const kind of ['logout', 'account_disable', 'grant_revoke', 'share_revoke']) {
      const ok = dryRun(`kovo.bind({ params: { revocationKind: '${kind}' } })\n${body}`)
      assert.doesNotMatch(ok.lines.join('\n'), /unknown_revocation_kind/, kind)
      assert.equal(ok.ready, true, `${kind}: ${ok.lines.join(' | ')}`)
    }
  })

  /** One recorded settlement round: [role, persona|null, method, path, status, body, cookie]. */
  type ArmRow = readonly [string, string | null, string, string, number, string, string | null]
  function settle(rows: readonly ArmRow[], revocationKind: string) {
    const facts = new Map<string, unknown>()
    const exchanges = rows.map(([role, persona, method, path, status, body, cookie], i) => {
      const seq = i + 1
      const exchangeId = `ex-${seq}`
      const headers: Record<string, string> = cookie ? { cookie } : {}
      const requestBody = method === 'GET' ? '' : '{}'
      const responseHeaders = { 'content-type': 'application/json' }
      facts.set(exchangeId, {
        seq,
        exchangeId,
        method,
        origin: T,
        pathAndQuery: path,
        status,
        requestHeaders: headers,
        rawRequestBody: requestBody,
        responseHeaders,
        rawResponseBody: body,
      })
      return {
        exchangeId,
        seq,
        origin: T,
        method,
        path,
        pathAndQuery: path,
        query: {},
        rawRequestUrl: `${T}${path}`,
        rawRequestHeaders: headers,
        rawRequestBody: requestBody,
        requestHeaders: headers,
        requestBody,
        requestJson: null,
        status,
        responseHeaders,
        responseBody: body,
        responseJson: JSON.parse(body || 'null'),
        actorPersona: persona ?? 'anonymous',
        actorTenant: persona ? 't1' : null,
        actorRole: persona ? 'member' : null,
        credentialFingerprint: persona ? `fp-${persona}` : null,
        roleTag: role,
        usedHandles: [] as string[],
      }
    })
    const core = {
      runId: 'run-temporal-kinds',
      targetOrigin: T,
      kernel: createProveHostKernel(),
      evidence: {
        kind: 'recorded',
        factLog: { getExchange: (id: string) => facts.get(id) },
        recordedIds: new Set(facts.keys()),
      },
      personaMap: new Map(),
      onCounter: undefined,
    } as unknown as ProveHostCore
    const state = {
      round: 1,
      exchanges,
      canaries: [],
      bindings: newProveRoundBindings({ revocationKind }),
      seq: 100,
    } as unknown as RoundState
    return settleTemporalSameSurface(core, state, {
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      script: '',
    })
  }
  const M = 'sid=member-session',
    O = 'sid=owner-session'
  const grantRows: ArmRow[] = [
    ['preGrantControl', 'member', 'GET', L, 403, DENIED, M],
    ['anonControl', null, 'GET', L, 401, DENIED, null],
    ['grantEvent', 'owner', 'POST', `${C}/members`, 201, '{"ok":true}', O],
    ['baselineAuthRead', 'member', 'GET', L, 200, LINKS, M],
    ['effectBefore', 'member', 'GET', C, 200, COLLECTION, M],
    ['revocationEvent', 'owner', 'DELETE', `${C}/members/member`, 204, '{}', O],
    ['effectAfter', 'member', 'GET', C, 404, DENIED, M],
    ['postRevokeReplay', 'member', 'GET', L, 200, LINKS, M],
  ]

  it('settlement: grant_revoke threads role:preGrantControl + role:grantEvent to the kernel and confirms', () => {
    const r = settle(grantRows, 'grant_revoke')
    assert.equal(r.confirmed, true, r.hint ?? '')
    assert.equal((r.receipt?.['exchangeIds'] as string[]).length, 8)
    const noGrant = settle(
      grantRows.filter(([role]) => role !== 'grantEvent'),
      'grant_revoke',
    )
    assert.equal(noGrant.confirmed, false)
    assert.equal(noGrant.reasonCode, 'grant_witness_missing')
  })

  it('settlement: an unknown kind is rejected before any arm reaches the kernel', () => {
    const r = settle(grantRows, 'role_downgrade')
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'unknown_revocation_kind')
    assert.match(r.hint ?? '', /account_disable \| grant_revoke \| share_revoke/)
  })
})
