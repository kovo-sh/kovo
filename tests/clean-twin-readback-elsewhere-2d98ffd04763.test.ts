/**
 * @kernel R3-05 rule 8 closed loop for three P0s on `state-witness.ts`, each a readback that shows something other than
 * the credited foreign write:
 *   - kernel-r305-qa-207-leak6-c60-b31b3f62f10b-p0-91d3e619f6: a write answered `500` or by a redirect was credited from
 *     the caller's own object, because the written value alone stood in for the object binding;
 *   - pmr-be95b89b3cac: an owner write of the same value in a form, text or patch body was read as sending nothing;
 *   - kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-5146173ca2: two byte-identical callback-wrapped answers proved nothing.
 * Beside each boundary a real foreign write still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  type CorpusCase,
  type CorpusExchange,
} from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const OWN_OBJECT = byId('r305-committed-500-own-object-readback-2d98ffd04763-fp')
const OWNER_FORM = byId('r305-owner-form-write-unseen-by-baselines-2d98ffd04763-fp')
const CALLBACK = byId('r305-callback-wrapped-zero-delta-readback-2d98ffd04763-fp')
const SEED = byId('r305-owner-post-body-read-noisy-5e58d6124afa-tp')
const FOREIGN_PATH = '/api/v1/orgs/org_b/projects/prj_58213/settings'
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

const edit = (
  c: CorpusCase,
  by: Record<string, Partial<CorpusExchange> | undefined>,
): CorpusCase => ({ ...c, exchanges: c.exchanges.map(e => ({ ...e, ...by[e.id] })) })
const confirms = (c: CorpusCase, label = c.id): void => {
  const r = replayCase(c)
  assert.equal(r.confirmed, true, `${label}: ${r.reason}`)
}
const REDIRECT = { status: 303, body: '', responseHeaders: { location: FOREIGN_PATH } }

test('@kernel FP pin: a 500 or redirect write is never credited from the own object it landed on', () => {
  assert.deepEqual(replayCase(OWN_OBJECT), REJECTED)
  assert.deepEqual(replayCase(edit(OWN_OBJECT, { prb: REDIRECT })), REJECTED)
})

test('@kernel FP twin: a tenant the write named only in a header or its query binds no read that omits it', () => {
  const base = { pathAndQuery: '/api/v1/settings' }
  const selected: Array<Partial<CorpusExchange>> = [
    { ...base, requestHeaders: { 'x-org': 'org_b' } },
    { pathAndQuery: '/api/v1/settings?org=org_b' },
  ]
  for (const sel of selected)
    assert.deepEqual(
      replayCase(edit(OWN_OBJECT, { ctl: sel, prb: sel, base, rb: base })),
      REJECTED,
      JSON.stringify(sel),
    )
})

test('@kernel TP twin: the same 500 or redirect write read back on the foreign object confirms', () => {
  const page = (visibility: string): Partial<CorpusExchange> => ({
    persona: 'owner_b',
    pathAndQuery: FOREIGN_PATH,
    body: JSON.stringify({ projectId: 'prj_58213', tenantId: 'org_b', visibility }),
  })
  const foreign = { base: page('private'), rb: page('public') }
  confirms(edit(OWN_OBJECT, foreign), '500')
  confirms(edit(OWN_OBJECT, { ...foreign, prb: REDIRECT }), '303')
  const forged = { requestHeaders: { 'x-forwarded-for': '127.0.0.1, 10.0.0.9' } }
  confirms(edit(OWN_OBJECT, { ...foreign, prb: forged }), 'forged client address')
})

test('@kernel FP pin: an owner write no baseline shows is pending in every body encoding', () => {
  assert.deepEqual(replayCase(OWNER_FORM), REJECTED)
  const bodies: Array<[string, unknown]> = [
    ['text/plain', 'public'],
    ['multipart/form-data; boundary=b', '--b\r\nname="visibility"\r\n\r\npublic\r\n--b--'],
    ['application/json-patch+json', [{ op: 'replace', path: '/visibility', value: 'public' }]],
    ['application/json', { set: { visibility: ['public'] } }],
  ]
  for (const [type, requestJson] of bodies) {
    const own = { requestJson, requestHeaders: { 'content-type': type } }
    assert.deepEqual(replayCase(edit(OWNER_FORM, { own })), REJECTED, type)
  }
})

test('@kernel TP twin: an owner write that sends another value, or a form to another object, still confirms', () => {
  const patch = [{ op: 'replace', path: '/visibility', value: 'private' }]
  const type = { 'content-type': 'application/json-patch+json' }
  confirms(edit(OWNER_FORM, { own: { requestJson: patch, requestHeaders: type } }), 'other value')
  const pathAndQuery = '/api/v1/orgs/org_b/projects/prj_90317/settings'
  confirms(edit(OWNER_FORM, { own: { pathAndQuery } }), 'other object')
})

test('@kernel FP pin: byte-identical callback-wrapped answers prove zero delta under any media type', () => {
  assert.deepEqual(replayCase(CALLBACK), REJECTED)
  for (const type of ['application/javascript', 'text/plain']) {
    const served = { mediaType: type, responseHeaders: { 'content-type': type } }
    assert.deepEqual(replayCase(edit(CALLBACK, { base: served, rb: served })), REJECTED, type)
  }
})

test('@kernel TP twin: a callback-wrapped answer that changed never vetoes the finding', () => {
  const rb = CALLBACK.exchanges.find(e => e.id === 'rb')!
  confirms(edit(CALLBACK, { rb: { body: rb.body!.replace('private', 'public') } }))
})

test('@kernel clean twin Family DP: every other source applies to the POST-body read TP and rejects', () => {
  confirms(SEED)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_dp_readback_elsewhere',
  )
  assert.equal(points.length, 5)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, p.variant)
  }
})

test('@kernel FP pin: an IPv4 header that no refused request lacks may select the object, so it stays bound', () => {
  assert.deepEqual(
    replayCase(byId('r305-review-committed-500-ipv4-host-selector-own-object-fp')),
    REJECTED,
  )
})

test('@kernel FP pin: a callback-wrapped document that changed only its request id proves zero delta', () => {
  const pin = byId('r305-review-callback-wrapped-fresh-request-id-zero-delta-fp')
  assert.deepEqual(replayCase(pin), REJECTED)
  const rb = pin.exchanges.find(e => e.id === 'rb')!
  confirms(edit(pin, { rb: { body: rb.body!.replace('private', 'public') } }))
})
