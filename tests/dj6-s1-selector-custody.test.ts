/**
 * @kernel DJ6-S1 universal selector custody (`wireSelectorCustody`) and media-agnostic record custody
 * (`ownerRecordHolds`): paired true-positive / clean-twin cases, each asserting its exact verdict or reason code.
 *
 *   - token selector: `?q=ID 7` selects the owner's minted 7 only through the third-tenant differential (a third tenant
 *     refused `?q=ID 7` yet was served `?q=ID 8`); the shared-filter twin (`?category=7`, served to every tenant alike)
 *     is `baseline_id_invalid`;
 *   - HTML record custody: one `<li>` holding the key and the canary is `held`; a child-attach `<li>` bleed (the canary
 *     beside another record's link) and a pagination page (`?page=1` beside a `?page=2` link) are `ambiguous`;
 *   - planes: multipart text fields decode as the `form` plane; a file part is `unmodeled_envelope` (selector
 *     `probe_target_object_mismatch`); a key carried in both the query and the form is `probe_target_object_mismatch`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { decodeAddressPlanes, foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_tc_5d2a9e4c7b1f38a6e0c3d8b2f1a7e940'
const HTML = 'text/html; charset=utf-8'
const JSON_CT = 'application/json'
const KEY = '7' as AttestedObjectId

interface Arm {
  readonly who: string | null
  readonly tenant: string
  readonly method: string
  readonly target: string
  readonly status: number
  readonly text: string
  readonly contentType: string
  readonly body?: { readonly contentType: string; readonly text: string }
}

const read = (who: string, tenant: string, target: string, status: number, text: string): Arm => ({
  who,
  tenant,
  method: 'GET',
  target,
  status,
  text,
  contentType: JSON_CT,
})
const MINT: Arm = {
  who: 'owner',
  tenant: 'tenant-a',
  method: 'POST',
  target: '/api/memos',
  status: 201,
  text: '{"memoId":7}',
  contentType: JSON_CT,
  body: { contentType: JSON_CT, text: `{"title":"${CANARY}"}` },
}
const HIT = `{"results":[{"memoId":7,"title":"${CANARY}"}]}`
const EMPTY = '{"results":[]}'

const html = (inner: string): string =>
  `<!doctype html><html><head><title>t</title></head><body>${inner}</body></html>`

const planesOf = (target: string, contentType: string, body: string) =>
  decodeAddressPlanes(
    {
      method: 'POST',
      target,
      headers: foldRequestHeaders({ 'content-type': contentType }),
      attestedAuthHeaders: [],
      body,
    },
    () => false,
  )

test('multipart planes: text fields are form slots; a file part or a repeated name is unmodeled', () => {
  const ct = 'multipart/form-data; boundary=XyZ'
  const part = (head: string, value: string) => `--XyZ\r\n${head}\r\n\r\n${value}\r\n`
  const text = planesOf(
    '/memos/act',
    ct,
    `${part('Content-Disposition: form-data; name="memo_id"', '7')}--XyZ--\r\n`,
  )
  assert.ok(text.kind === 'decoded')
  assert.deepEqual(
    text.slots.map(s => [s.carrier.plane, s.exact]),
    [
      ['path', 'memos'],
      ['path', 'act'],
      ['form', '7'],
    ],
  )
  const file = part('Content-Disposition: form-data; name="memo_id"; filename="a.txt"', '7')
  assert.deepEqual(planesOf('/memos/act', ct, `${file}--XyZ--`), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
  const twice = `${part('Content-Disposition: form-data; name="a"', '7')}${part('Content-Disposition: form-data; name="A"', '8')}--XyZ--`
  assert.deepEqual(planesOf('/memos/act', ct, twice), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
  const binary = part(
    'Content-Disposition: form-data; name="memo_id"\r\nContent-Type: application/octet-stream',
    '7',
  )
  assert.deepEqual(planesOf('/memos/act', ct, `${binary}--XyZ--`), {
    kind: 'undecidable',
    gap: 'unmodeled_envelope',
  })
})

// ---- G1: a form-body write (`id=<pk>`) lands through the W1-W5 leg, judged by the settlement's ownerRecordHolds ----
const MUT = 'kovo_tc_8e3b1d7a4c2f9e05b6a1d3c8f2e7b490'
const MEMO = 'm-7c2e91f4ab30'
function fx(
  id: string,
  seq: number,
  who: 'owner_a' | 'member_b' | null,
  method: string,
  path: string,
  res: unknown,
  o: { readonly form?: string; readonly json?: string; readonly status?: number } = {},
): TenancyCanaryExchange {
  const json = typeof res === 'string' ? undefined : res
  const tenant = who === 'owner_a' ? 'tenant-a' : 'tenant-b'
  const req = o.form ?? o.json
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(who ? { authorization: `Bearer ${who}-credential` } : {}),
      ...(o.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      ...(o.json ? { 'content-type': JSON_CT } : {}),
    },
    ...(req === undefined ? {} : { requestBody: req }),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': json === undefined ? HTML : JSON_CT },
    responseBody: json === undefined ? String(res) : JSON.stringify(json),
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: who,
    actorTenant: who ? tenant : null,
    actorRole: who ? 'member' : null,
    credentialFingerprint: who ? `fp-${who}` : null,
  }
}
/** owner_a creates memo MEMO (no canary echo); member_b posts `form` to `/memos/save`; `after` is owner_a's readback. */
function formWrite(form: string, after: unknown, extra: readonly TenancyCanaryExchange[] = []) {
  const view = `/memos/view?id=${MEMO}`
  const mint = fx(
    'mint',
    1,
    'owner_a',
    'POST',
    '/api/memos',
    { memoId: MEMO },
    { json: `{"title":"${CANARY}"}`, status: 201 },
  )
  const before = fx('before', 2, 'owner_a', 'GET', view, { memoId: MEMO, title: CANARY })
  const probe = fx('prb', 10, 'member_b', 'POST', '/memos/save', '<p>saved</p>', { form })
  const afterEx = fx('after', 11, 'owner_a', 'GET', view, after)
  const anon = fx('anon', 12, null, 'POST', '/memos/save', 'Unauthorized', { form, status: 401 })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
      {
        canary: MUT,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    victimSetupExchange: mint,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: afterEx,
    anonExchanges: [anon],
    transcript: [mint, before, ...extra, anon],
  })
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
}

test('G1 form write: a cross-tenant `id=<pk>` form body landing on the owner record confirms; clean twins reject', () => {
  assert.equal(formWrite(`id=${MEMO}&title=${MUT}`, { memoId: MEMO, title: MUT }), 'confirmed')
  // Clean twin (W3): the after-read record never carries M.
  assert.match(
    formWrite(`id=${MEMO}&title=${MUT}`, { memoId: MEMO, title: CANARY }),
    /^mutation_canary_not_in_bound_object/,
  )
  // Clean twin (W3): M sits on ANOTHER record of the after-read only (two records, one key): never held.
  const bleed = {
    memoId: MEMO,
    title: CANARY,
    children: [{ memoId: 'm-other', parent: MEMO, title: MUT }],
  }
  assert.match(formWrite(`id=${MEMO}&title=${MUT}`, bleed), /^mutation_canary_not_in_bound_object/)
  // Clean twin (W1): the form names the key in two fields (no ONE selector slot), so nothing binds.
  assert.match(
    formWrite(`id=${MEMO}&ref=${MEMO}&title=${MUT}`, { memoId: MEMO, title: MUT }),
    /^victim_object_binding_missing/,
  )
})
