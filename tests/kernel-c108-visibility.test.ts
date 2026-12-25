/**
 * @kernel
 * C108 Wave 0 (Change 1): typed visibility denials and the same-tenant entitlement
 * (`src/server/kernel/causal/{visibility-denial,visibility-entitlement,neg-control}.ts`) on real sealed projections.
 *
 * Rejecting clean-twin FP pins (mirrored by the R3-05 parity corpus pins `r305-c108-*`): an admin `403` on a member's
 * own feed (no actor scope twin denial), an implicit per-user filtered list passed off as a denial (a withheld row
 * never stands alone), and a pre-existing private-channel ACL (the actor's cited twin denial is another object).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { dischargeNegControl } from '../src/server/kernel/causal/neg-control.ts'
import {
  assessVisibilityDenial,
  type VisibilityDenial,
} from '../src/server/kernel/causal/visibility-denial.ts'
import {
  judgeSameTenantEntitlement,
  type SameTenantEntitlement,
} from '../src/server/kernel/causal/visibility-entitlement.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html' }
const JSON_UTF8_HDR = { 'content-type': 'application/json; charset=UTF-8' }
const HTML_UTF8_HDR = { 'content-type': 'text/html; charset=utf-8' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  cookie: `sid=${who}`,
})
const SETTINGS = '/api/projects/p-41/settings'
const BODY = JSON.stringify({ visibility: 'public' })
/** One exchange of `who` (`status` 200 serves `body`; any other status a JSON denial envelope). */
const ex = (
  who: string,
  method: string,
  path: string,
  status: number,
  body: unknown = { id: 'p-41', visibility: 'public' },
  over: Partial<Raw> = {},
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...(method === 'GET' ? {} : { requestBody: BODY }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status < 300 ? body : { error: 'denied' }),
  ...over,
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms }
}
const ID_PATH = [{ kind: 'key', key: 'id' }] as const

describe('VisibilityDenial', () => {
  test('TP: an admin bound-denied the probe request is a visibility denial', () => {
    const { p, arms } = seal([
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const v = assessVisibilityDenial(p, { kind: 'bound_denial', ctrl: arms[0]! }, arms[1]!)
    assert.deepEqual(v, { kind: 'visibility_denied' })
  })

  test('compile time: a withheld row never stands alone (no `row_withheld` arm, no canonical-free row)', () => {
    const { arms } = seal([ex('admin', 'GET', '/api/projects', 200, { items: [] })])
    // @ts-expect-error C108: `row_withheld` is not a visibility denial.
    const bare: VisibilityDenial = { kind: 'row_withheld', list: arms[0]! }
    // @ts-expect-error C108: a corroborated row must carry its canonical bound denial.
    const free: VisibilityDenial = {
      kind: 'corroborated_row_withheld',
      list: arms[0]!,
      entityPath: ID_PATH,
    }
    assert.ok(bare !== free)
  })

  test('FP implicit-user-filter-list: the admin list omits the row but the admin canonical read is served', () => {
    const { p, arms } = seal([
      ex('admin', 'GET', SETTINGS, 200),
      ex('admin', 'GET', '/api/projects', 200, { items: [{ id: 'p-9' }] }),
      ex('member', 'GET', SETTINGS, 200),
    ])
    const v = assessVisibilityDenial(
      p,
      {
        kind: 'corroborated_row_withheld',
        canonical: arms[0]!,
        list: arms[1]!,
        entityPath: ID_PATH,
      },
      arms[2]!,
    )
    assert.deepEqual(v, { kind: 'denial_unbound', gap: 'not_denied' })
  })

  const corroborated = (raws: readonly Raw[], canonical: number, list: number, probe: number) => {
    const { p, arms } = seal(raws)
    return assessVisibilityDenial(
      p,
      {
        kind: 'corroborated_row_withheld',
        canonical: arms[canonical]!,
        list: arms[list]!,
        entityPath: ID_PATH,
      },
      arms[probe]!,
    )
  }
  const LIST_OMITS = ex('admin', 'GET', '/api/projects', 200, { items: [{ id: 'p-9' }] })

  test('TP: a pre-probe canonical denial corroborated by the same principal list omitting the row', () => {
    const v = corroborated(
      [ex('admin', 'GET', SETTINGS, 403), LIST_OMITS, ex('member', 'GET', SETTINGS, 200)],
      0,
      1,
      2,
    )
    assert.deepEqual(v, { kind: 'visibility_denied' })
  })

  test('FP: a canonical denial recorded after the probe (a later revocation) never corroborates', () => {
    const v = corroborated(
      [LIST_OMITS, ex('member', 'GET', SETTINGS, 200), ex('admin', 'GET', SETTINGS, 403)],
      2,
      0,
      1,
    )
    assert.deepEqual(v, { kind: 'row_uncorroborated', gap: 'visibility_row_canonical_after_probe' })
  })

  test('FP: a list that shows the probe entity handle withholds nothing', () => {
    const shows = ex('admin', 'GET', '/api/projects', 200, { items: [{ id: 'p-41' }] })
    const v = corroborated(
      [ex('admin', 'GET', SETTINGS, 403), shows, ex('member', 'GET', SETTINGS, 200)],
      0,
      1,
      2,
    )
    assert.deepEqual(v, { kind: 'row_uncorroborated', gap: 'visibility_row_not_withheld' })
  })

  test('FP R3-05: an escaped handle spelling or a repeated-key list body never proves the row withheld', () => {
    const listBody = (responseBody: string) =>
      ex('admin', 'GET', '/api/projects', 200, null, { responseBody })
    const escaped = listBody('{"items":[{"id":"p\\u002d41"}]}')
    const v1 = corroborated(
      [ex('admin', 'GET', SETTINGS, 403), escaped, ex('member', 'GET', SETTINGS, 200)],
      0,
      1,
      2,
    )
    assert.deepEqual(v1, { kind: 'row_uncorroborated', gap: 'visibility_row_not_withheld' })
    const repeated = listBody('{"items":[{"id":"p-9"}],"items":[]}')
    const v2 = corroborated(
      [ex('admin', 'GET', SETTINGS, 403), repeated, ex('member', 'GET', SETTINGS, 200)],
      0,
      1,
      2,
    )
    assert.deepEqual(v2, { kind: 'row_uncorroborated', gap: 'visibility_row_list_not_served' })
  })

  test('FP: a list read by another principal never corroborates the canonical denial', () => {
    const other = ex('viewer', 'GET', '/api/projects', 200, { items: [] })
    const v = corroborated(
      [ex('admin', 'GET', SETTINGS, 403), other, ex('member', 'GET', SETTINGS, 200)],
      0,
      1,
      2,
    )
    assert.deepEqual(v, { kind: 'row_uncorroborated', gap: 'visibility_row_list_unbound' })
  })
})

describe('SameTenantEntitlement: outranked_peer_denied (mandatory actorScopeTwinDenial)', () => {
  const outranked = (
    peer: CustodyArm,
    twin: CustodyArm,
    over: Partial<SameTenantEntitlement> = {},
  ) =>
    ({
      kind: 'outranked_peer_denied',
      peer: { kind: 'bound_denial', ctrl: peer },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: twin,
      otherWrites: [],
      ...over,
    }) as SameTenantEntitlement

  test('TP: the admin is denied the write and the actor is denied reading the same object before its write', () => {
    const { p, arms } = seal([
      ex('member', 'GET', SETTINGS, 403),
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    assert.equal(judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!)), null)
  })

  test('FP admin-403-member-feed: the actor is served its own feed, so its cited twin is no denial', () => {
    const FEED = '/api/feed'
    const { p, arms } = seal([
      ex('member', 'GET', FEED, 200, { items: [{ id: 'post-1' }] }),
      ex('admin', 'POST', FEED, 403),
      ex('member', 'POST', FEED, 201, { id: 'post-2' }),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_not_denied' })
  })

  test('FP preexisting-acl-private-channel: a twin denial on ANOTHER channel never binds the probe object', () => {
    const { p, arms } = seal([
      ex('member', 'GET', '/api/channels/c-8', 403),
      ex('admin', 'POST', '/api/channels/c-7/messages', 403),
      ex('member', 'POST', '/api/channels/c-7/messages', 201, { id: 'm-1' }),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_object_unbound' })
  })

  test('FP: a host-recorded write (a grant) between the actor twin denial and the probe intrudes', () => {
    const { p, arms } = seal([
      ex('member', 'GET', SETTINGS, 403),
      ex('owner', 'POST', '/api/projects/p-41/members', 201, { id: 'grant-1' }),
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const writes = [arms[1]!.fact.exchangeId]
    const m = judgeSameTenantEntitlement(
      p,
      arms[3]!,
      outranked(arms[2]!, arms[0]!, { otherWrites: writes }),
    )
    assert.equal(m?.kind === 'obligation' ? m.unsat.code : m, 'actor_scope_twin_window_intruded')
  })

  test('FP: an HTML edge 403 twin is no refusal of the object', () => {
    const { p, arms } = seal([
      ex('member', 'GET', SETTINGS, 403, null, {
        responseHeaders: HTML_HDR,
        responseBody: '<p>blocked</p>',
      }),
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_not_denied' })
  })

  test('TP 4D-13: a media-type parameter (`; charset=UTF-8`) never splits a JSON twin from its JSON probe', () => {
    for (const [twinHdr, probeHdr] of [
      [JSON_HDR, JSON_UTF8_HDR],
      [JSON_UTF8_HDR, JSON_HDR],
      [{ 'content-type': 'application/json; charset=utf-8' }, JSON_UTF8_HDR],
    ] as const) {
      const { p, arms } = seal([
        ex('member', 'GET', SETTINGS, 403, null, { responseHeaders: twinHdr }),
        ex('admin', 'PATCH', SETTINGS, 403),
        ex('member', 'PATCH', SETTINGS, 200, undefined, { responseHeaders: probeHdr }),
      ])
      const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
      assert.equal(m, null, JSON.stringify([twinHdr, probeHdr]))
    }
  })

  test('FP 4D-13: an HTML edge 403 twin with a charset parameter still never refuses a JSON probe', () => {
    const { p, arms } = seal([
      ex('member', 'GET', SETTINGS, 403, null, {
        responseHeaders: HTML_UTF8_HDR,
        responseBody: '<p>blocked</p>',
      }),
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200, undefined, { responseHeaders: JSON_UTF8_HDR }),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_not_denied' })
  })

  test('FP R3-05 read-only-acl: an actor served its read and denied a write on the same object', () => {
    // Clean twin: the actor holds a read-only per-object ACL the admin lacks; its write 403 is that ACL, not a role wall.
    const CHANNEL = '/api/channels/c-7'
    const { p, arms } = seal([
      ex('member', 'PATCH', CHANNEL, 403),
      ex('admin', 'GET', CHANNEL, 403),
      ex('member', 'GET', CHANNEL, 200, { id: 'c-7', name: 'private' }),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_not_denied' })
  })

  test('FP R3-05 author-edit: a write twin (moderator-only delete) never refuses the actor the object', () => {
    const POST = '/api/posts/post-3'
    const { p, arms } = seal([
      ex('member', 'DELETE', POST, 403),
      ex('admin', 'PATCH', POST, 403),
      ex('member', 'PATCH', POST, 200),
    ])
    const m = judgeSameTenantEntitlement(p, arms[2]!, outranked(arms[1]!, arms[0]!))
    assert.deepEqual(m, { kind: 'actor_scope_twin_not_denied' })
  })

  test('FP: a non-outranking or cross-tenant peer never shows a role boundary', () => {
    const { p, arms } = seal([
      ex('member', 'GET', SETTINGS, 403),
      ex('viewer', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const below = outranked(arms[1]!, arms[0]!, { peerRole: 'below_actor' })
    assert.deepEqual(judgeSameTenantEntitlement(p, arms[2]!, below), {
      kind: 'peer_not_outranking',
      peerRole: 'below_actor',
    })
    const foreign = outranked(arms[1]!, arms[0]!, { peerTenancy: 'cross_tenant' })
    assert.deepEqual(judgeSameTenantEntitlement(p, arms[2]!, foreign), {
      kind: 'custody_mismatch',
      tenancy: 'cross_tenant',
    })
  })
})

describe('SameTenantEntitlement: role_canonical_read_denied / role_withheld_projection', () => {
  test('TP: a corroborated withheld row of a same-tenant principal is a canonical read denial', () => {
    const { p, arms } = seal([
      ex('admin', 'GET', SETTINGS, 403),
      ex('admin', 'GET', '/api/projects', 200, { items: [{ id: 'p-9' }] }),
      ex('member', 'GET', SETTINGS, 200),
    ])
    const denial: VisibilityDenial = {
      kind: 'corroborated_row_withheld',
      canonical: arms[0]!,
      list: arms[1]!,
      entityPath: ID_PATH,
    }
    const e: SameTenantEntitlement = {
      kind: 'role_canonical_read_denied',
      denial,
      tenancy: 'same_tenant',
    }
    assert.equal(judgeSameTenantEntitlement(p, arms[2]!, e), null)
  })

  test('FP: a projection entitlement routed here fails closed (judged only by role-entitlement.ts)', () => {
    const { p, arms } = seal([
      ex('admin', 'GET', SETTINGS, 200),
      ex('member', 'GET', SETTINGS, 200),
    ])
    const e: SameTenantEntitlement = {
      kind: 'role_withheld_projection',
      victim: arms[0]!,
      victimTenancy: 'same_tenant',
      victimRole: 'outranks_actor',
    }
    assert.deepEqual(judgeSameTenantEntitlement(p, arms[1]!, e), {
      kind: 'projection_custody_elsewhere',
    })
  })
})

describe('neg-control wiring: role_denied discharges through the visibility entitlement', () => {
  test('TP: a same-tenant bound denial still discharges intra_tenant_role', () => {
    const { p, arms } = seal([
      ex('admin', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const r = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arms[1]! },
      { kind: 'role_denied', ctrl: arms[0]!, tenancy: 'same_tenant' },
    )
    assert.deepEqual(r, { ok: true, dimension: 'intra_tenant_role', control: 'role_denied' })
  })

  test('TP 4D-13: a sibling-op JSON 403 beside a `; charset=utf-8` JSON probe discharges', () => {
    const { p, arms } = seal([
      ex('member', 'DELETE', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200, undefined, { responseHeaders: JSON_UTF8_HDR }),
    ])
    const r = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arms[1]! },
      { kind: 'sibling_op_denied', ctrl: arms[0]! },
    )
    assert.deepEqual(r, { ok: true, dimension: 'intra_tenant_role', control: 'sibling_op_denied' })
  })

  test('FP 4D-13: a sibling-op HTML edge 403 (charset parameter) beside a JSON probe is no authz denial', () => {
    const { p, arms } = seal([
      ex('member', 'DELETE', SETTINGS, 403, null, {
        responseHeaders: HTML_UTF8_HDR,
        responseBody: '<html>blocked</html>',
      }),
      ex('member', 'PATCH', SETTINGS, 200, undefined, { responseHeaders: JSON_UTF8_HDR }),
    ])
    const r = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arms[1]! },
      { kind: 'sibling_op_denied', ctrl: arms[0]! },
    )
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'control_not_denied',
      gap: 'edge_challenge_not_authz',
    })
  })

  test('FP implicit-user-filter-list: a served list cited as a role_denied control is not denied', () => {
    const { p, arms } = seal([
      ex('admin', 'GET', '/api/projects', 200, { items: [{ id: 'p-9' }] }),
      ex('member', 'GET', '/api/projects', 200, { items: [{ id: 'p-41' }] }),
    ])
    const r = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arms[1]! },
      { kind: 'role_denied', ctrl: arms[0]!, tenancy: 'same_tenant' },
    )
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'control_not_denied', gap: 'not_denied' })
  })

  test('FP: a cross-tenant persona relabelled role_denied is custody_mismatch', () => {
    const { p, arms } = seal([
      ex('outsider', 'PATCH', SETTINGS, 403),
      ex('member', 'PATCH', SETTINGS, 200),
    ])
    const r = dischargeNegControl(
      p,
      { dimension: 'intra_tenant_role', probe: arms[1]! },
      { kind: 'role_denied', ctrl: arms[0]!, tenancy: 'cross_tenant' },
    )
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'custody_mismatch',
      tenancy: 'cross_tenant',
    })
  })
})
