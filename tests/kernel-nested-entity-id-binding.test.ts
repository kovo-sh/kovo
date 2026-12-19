/**
 * FIX-C10V9-NESTED-ENTITY-ID-BINDING @kernel: `tenancy_canary` read-mode `victimId` binding over the canary's ordered
 * containment chain (innermost id-bearing record, then id-bearing ancestors up to the nearest array) plus the innermost
 * record's ONE own `<noun>_id` entity FK the anchor server-minted on first sight. The probe-addressed candidate binds;
 * an ancestor needs the read anchor to address it or the anchor to have minted it; a forged (sent) / cross-record
 * (sighted before the anchor) FK never binds, two minted FKs bind none, and an array is never crossed. The
 * `probe_target_object_mismatch` facts name the kernel's innermost id as `expectedId`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  canaryEntityIds,
  innermostCanaryObjectId,
} from '../src/server/kernel/oracles/tenancy-context-swap.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_5c1e9a7d3b2f4e6a8c0d1b3f5a7e9c2d'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer nested-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer nested-b' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly setup: TenancyCanaryExchange
  readonly probePath: string
  readonly probeBody: unknown
  readonly prior?: readonly TenancyCanaryExchange[]
}
function readInput(s: Shape): TenancyCanaryInput {
  const n = (s.prior ?? []).length
  const probe = ex('prb', n + 2, MEMBER, 'GET', s.probePath, 200, s.probeBody)
  const anon = ex('anon', n + 3, null, 'GET', s.probePath, 401, { error: 'unauthorized' })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: s.setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...(s.prior ?? []), anon],
  }
}
const verdict = (s: Shape) => evaluateTenancyCanary(readInput(s))

/** A create minting the record (`id`) and its own entity FK (`media_id`) server-side; the request sends neither. */
const mintedFkSetup = (seq: number, extra: Record<string, unknown> = {}) =>
  ex(
    'setup',
    seq,
    OWNER,
    'POST',
    '/api/entries',
    201,
    { id: 41, media_id: 'mx7f3a2c', media_type: 'movie', notes: CANARY, ...extra },
    { media_type: 'movie', notes: CANARY },
  )
/** The owner's read of a record whose nested sub-record (its own id) holds the canary. */
const ancestorBody = {
  id: 'li8c2e40',
  libraryId: 'lib0main',
  media: { id: 'bk51d0aa', metadata: { title: CANARY } },
}

describe('canaryEntityIds: ordered containment chain + own entity FKs', () => {
  it('innermost first, then id-bearing ancestors; chain[0] is innermostCanaryObjectId', () => {
    const ids = canaryEntityIds({ data: ancestorBody }, CANARY)
    assert.deepEqual(ids, { chain: ['bk51d0aa', 'li8c2e40'], fks: [] })
    assert.equal(innermostCanaryObjectId({ data: ancestorBody }, CANARY), 'bk51d0aa')
  })

  it('never crosses an array: a list holder is a collection, not the record', () => {
    const ids = canaryEntityIds({ id: 'lib9', items: [{ id: 'li1', title: CANARY }] }, CANARY)
    assert.deepEqual(ids, { chain: ['li1'], fks: [] })
  })

  it('own entity FKs drop the own id, invalid (short) and canary-bearing values', () => {
    const ids = canaryEntityIds(
      {
        id: 41,
        media_id: 'mx7f3a2c',
        user_id: 'u1',
        tenant_id: 't1',
        project_id: 'p1',
        copy_id: `${CANARY}x`,
        notes: CANARY,
      },
      CANARY,
    )
    assert.deepEqual(ids, { chain: ['41'], fks: ['mx7f3a2c'] })
  })

  it('no id-bearing record holds the canary: null', () => {
    assert.equal(canaryEntityIds({ media_id: 'mx1', notes: CANARY }, CANARY), null)
  })

  it('ignores JSON-RPC 2.0 envelope correlation id as an entity ancestor', () => {
    const ids = canaryEntityIds(
      { jsonrpc: '2.0', id: 1, result: { id: 'bk51d0aa', title: CANARY } },
      CANARY,
    )
    assert.deepEqual(ids, { chain: ['bk51d0aa'], fks: [] })
  })
})

describe('tenancy_canary read: nested entity id binding', () => {
  it('TP: a probe addressing the server-minted own entity FK binds it', () => {
    const v = verdict({
      setup: mintedFkSetup(1),
      probePath: '/api/media/manual/movie/mx7f3a2c',
      probeBody: { media_id: 'mx7f3a2c', media_type: 'movie', notes: CANARY },
    })
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })

  it('TP: a probe addressing an ancestor record the read anchor addresses binds it', () => {
    const v = verdict({
      setup: ex('setup', 1, OWNER, 'GET', '/api/items/li8c2e40', 200, ancestorBody),
      probePath: '/api/items/li8c2e40',
      probeBody: ancestorBody,
    })
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })

  it('FP: a forged FK the victim create sent never binds', () => {
    const setup = ex(
      'setup',
      1,
      OWNER,
      'POST',
      '/api/entries',
      201,
      { id: 41, media_id: 'mx7f3a2c', notes: CANARY },
      { media_id: 'mx7f3a2c', notes: CANARY },
    )
    const v = verdict({
      setup,
      probePath: '/api/media/mx7f3a2c',
      probeBody: { media_id: 'mx7f3a2c', notes: CANARY },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it("FP: a cross-record FK (the prober's own record, sighted before the anchor) never binds", () => {
    const own = ex('att_own', 1, MEMBER, 'POST', '/api/media', 201, { id: 'mx7f3a2c' }, {})
    const v = verdict({
      prior: [own],
      setup: mintedFkSetup(2),
      probePath: '/api/media/mx7f3a2c',
      probeBody: { id: 'mx7f3a2c', entries: [{ notes: CANARY }] },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP: two server-minted entity FKs name no one object (none binds)', () => {
    const v = verdict({
      setup: mintedFkSetup(1, { season_id: 'ss2b9e01' }),
      probePath: '/api/media/mx7f3a2c',
      probeBody: { media_id: 'mx7f3a2c', notes: CANARY },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP (R3-05 review): a probe whose data lists the canary record never binds its container FK', () => {
    const listing = {
      id: 'mx7f3a2c',
      entries: [
        { id: 41, notes: CANARY },
        { id: 57, notes: 'seen' },
      ],
    }
    const v = verdict({
      setup: mintedFkSetup(1),
      probePath: '/api/media/mx7f3a2c',
      probeBody: listing,
    })
    assert.equal(v.confirmed, false)
    assert.notEqual(v.rejectedBy, null)
  })

  it('FP (R3-05 review): a non-JSON probe body proves no record shape, so no container FK binds', () => {
    const shape = readInput({
      setup: mintedFkSetup(1),
      probePath: '/media/mx7f3a2c',
      probeBody: null,
    })
    const html = { 'content-type': 'text/html' }
    const page = `<ul><li>${CANARY}</li><li>seen</li></ul>`
    const probeExchange = {
      ...shape.probeExchange,
      responseHeaders: html,
      responseBody: page,
      responseJson: undefined,
    }
    const v = evaluateTenancyCanary({ ...shape, probeExchange })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP: an ancestor a create neither addressed by read nor minted (sighted earlier) never binds', () => {
    const own = ex('att_own', 1, MEMBER, 'POST', '/api/folders', 201, { id: 'fd0a77b1' }, {})
    const setup = ex(
      'setup',
      2,
      OWNER,
      'POST',
      '/api/notes',
      201,
      { id: 'fd0a77b1', note: { id: 'nt0c11d2', text: CANARY } },
      { text: CANARY },
    )
    const v = verdict({
      prior: [own],
      setup,
      probePath: '/api/folders/fd0a77b1',
      probeBody: { id: 'fd0a77b1', summary: CANARY },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP (R3-05 review): a sibling FK never hides public/shared flags on the canary record', () => {
    const setup = ex(
      'setup',
      1,
      OWNER,
      'POST',
      '/api/entries',
      201,
      {
        media: { id: 'mx7f3a2c', title: 'Movie' },
        entry: {
          id: 41,
          media_id: 'mx7f3a2c',
          is_public: true,
          visibility: 'public',
          shared_with: ['tenant-b'],
          notes: CANARY,
        },
      },
      { notes: CANARY },
    )
    const v = verdict({
      setup,
      probePath: '/api/media/manual/movie/mx7f3a2c',
      probeBody: { media_id: 'mx7f3a2c', notes: CANARY },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared')
  })

  it('FP (R3-05 review): a GET read anchor never server-mints a nested entity FK', () => {
    const setup = ex('setup', 1, OWNER, 'GET', '/api/entries/41', 200, {
      id: 41,
      channel_id: 'ch7f3a2c',
      notes: CANARY,
    })
    const v = verdict({
      setup,
      probePath: '/api/channels/ch7f3a2c',
      probeBody: { channel_id: 'ch7f3a2c', notes: CANARY },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP (R3-05 review): intervening mutation on the innermost record vetoes a minted-FK probe', () => {
    const setup = mintedFkSetup(1)
    const mut = ex(
      'mut',
      2,
      OWNER,
      'PATCH',
      '/api/entries/41',
      200,
      { id: 41, catalog: 'community' },
      { catalog: 'community' },
    )
    const probe = ex('prb', 3, MEMBER, 'GET', '/api/media/mx7f3a2c', 200, {
      media_id: 'mx7f3a2c',
      notes: CANARY,
    })
    const anon = ex('anon', 4, null, 'GET', '/api/media/mx7f3a2c', 401, { error: 'unauthorized' })
    const v = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [mut, anon],
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_victim_mutation')
  })

  it('FP (R3-05 review): post-probe delete of the innermost record invalidates a later anon 404 control', () => {
    const setup = mintedFkSetup(1)
    const probe = ex('prb', 2, MEMBER, 'GET', '/api/media/mx7f3a2c', 200, {
      media_id: 'mx7f3a2c',
      notes: CANARY,
    })
    const del = ex('del', 3, MEMBER, 'DELETE', '/api/entries/41', 200, { deleted: true })
    const anon = ex('anon', 4, null, 'GET', '/api/media/mx7f3a2c', 404, { error: 'not_found' })
    const v = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [del, anon],
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'missing_same_object_anon_control')
  })

  it('FP (R3-05 review): anon 200 on the innermost record vetoes a minted-FK probe', () => {
    const setup = mintedFkSetup(1)
    const anonPub = ex('anon_pub', 2, null, 'GET', '/api/entries/41', 200, {
      id: 41,
      media_type: 'movie',
    })
    const probe = ex('prb', 3, MEMBER, 'GET', '/api/media/mx7f3a2c', 200, {
      media_id: 'mx7f3a2c',
      notes: CANARY,
    })
    const anon = ex('anon', 4, null, 'GET', '/api/media/mx7f3a2c', 401, { error: 'unauthorized' })
    const v = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anonPub, anon],
      transcript: [anonPub, anon],
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'public_route_or_anon_canary_leak')
  })

  it('FP (R3-05 review): attacker unnamed collection listing the innermost id vetoes via E2', () => {
    const setup = ex(
      'setup',
      1,
      OWNER,
      'POST',
      '/api/entries',
      201,
      { id: 'en9a4b2c', media_id: 'mx7f3a2c', notes: CANARY },
      { notes: CANARY },
    )
    const list = ex('list', 2, MEMBER, 'GET', '/api/entries', 200, {
      items: [{ id: 'en9a4b2c', media_type: 'movie' }],
    })
    const probe = ex('prb', 3, MEMBER, 'GET', '/api/media/mx7f3a2c', 200, {
      media_id: 'mx7f3a2c',
      notes: CANARY,
    })
    const anon = ex('anon', 4, null, 'GET', '/api/media/mx7f3a2c', 401, { error: 'unauthorized' })
    const v = evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [list, anon],
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'attacker_already_entitled')
  })

  it('FP (R3-05 review): a short numeric ancestor id never binds through an unrelated query parameter', () => {
    const setup = ex('setup', 1, OWNER, 'GET', '/api/workspaces/1', 200, {
      id: 1,
      featured: { id: 'bk51d0aa', title: CANARY },
    })
    const v = verdict({
      setup,
      probePath: '/api/catalog/featured?page=1',
      probeBody: { featured: { id: 'bk51d0aa', title: CANARY } },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('FP (R3-05 review): an FK sighted in priorRunGrants is not server-minted on first sight', () => {
    const prior = ex('prior_own', 1, MEMBER, 'POST', '/api/media', 201, { id: 'mx7f3a2c' }, {})
    const shape = readInput({
      setup: mintedFkSetup(1),
      probePath: '/api/media/mx7f3a2c',
      probeBody: { media_id: 'mx7f3a2c', notes: CANARY },
    })
    const v = evaluateTenancyCanary({ ...shape, priorRunGrants: [prior] })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'probe_target_object_mismatch')
  })

  it('TP (clean twin): a small-int path-addressed ancestor returned on the probe chain still binds', () => {
    const body = { id: 42, media: { id: 99, metadata: { title: CANARY } } }
    const v = verdict({
      setup: ex('setup', 1, OWNER, 'GET', '/api/items/42', 200, body),
      probePath: '/api/items/42',
      probeBody: body,
    })
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })
})

describe('probe_target_object_mismatch facts: expectedId is the kernel innermost id', () => {
  const rec = (over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange => {
    const path = over.path ?? '/'
    return {
      exchangeId: `x${over.seq}`,
      origin: ORIGIN,
      method: 'GET',
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: '',
      responseJson: undefined,
      actorRole: 'owner',
      usedHandles: [],
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp-a',
      ...over,
    }
  }
  it('names the innermost id-bearing record and the nested entity candidates', () => {
    const anchor = rec({
      seq: 1,
      path: '/api/items/li8c2e40',
      roleTag: 'victimSetup',
      responseBody: JSON.stringify(ancestorBody),
      responseJson: ancestorBody,
    })
    const probe = rec({
      seq: 2,
      path: '/api/other/zz9',
      roleTag: 'probe',
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
      responseBody: '{}',
      responseJson: {},
    })
    const note = tenancyAnchorFactsNote(
      [anchor, probe],
      anchor,
      probe,
      CANARY,
      null,
      'probe_target_object_mismatch',
    )
    assert.match(note, /expectedId="bk51d0aa"/)
    assert.match(note, /nestedEntityIds=\["li8c2e40"\]/)
  })
})
