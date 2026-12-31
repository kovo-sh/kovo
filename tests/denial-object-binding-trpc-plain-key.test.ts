/**
 * Rung 1 ($0, pure, SYNTHETIC app): two tRPC procedures of one namespace name one object by a key that is no id (a slug,
 * or a bare scalar input), so the actor's own refusal on one is a sibling fact of a probe on the other. A plain field
 * sent beside an id may be the object's container (`orgSlug`), so two calls that differ in it never name one object.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { protocolCallOf } from '../src/server/verify/policy-corroboration/protocol-call.ts'
import {
  probeObjectSiblingDenied,
  shownSiblingsOf,
} from '../src/server/verify/policy-corroboration/sibling-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'https://app-a.test'
const [ACTOR, OWNER] = ['principal_b', 'principal_a']
const JSON_TYPE = { 'content-type': 'application/json' }
const SERVED = '{"result":{"data":{"title":"x"}}}'
const REFUSED =
  '{"error":{"message":"no","code":-32003,"data":{"code":"FORBIDDEN","httpStatus":403}}}'

type Verb = 'GET' | 'POST'
const factOf = (
  exchangeId: string,
  who: string,
  method: Verb,
  procedure: string,
  input: unknown,
  status: number,
): KisFact => {
  const path = `/api/trpc/${procedure}`
  const text = JSON.stringify(input)
  return {
    ...{ exchangeId, seq: 1, origin: ORIGIN, method, status },
    path: method === 'GET' ? `${path}?input=${encodeURIComponent(text)}` : path,
    ...{ actorPersona: who, actorTenant: 'tenant-a', stateUniverse: { kind: 'canonical' } },
    ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
    ...(method === 'POST' ? { requestBody: text } : {}),
    responseBody: status === 200 ? SERVED : REFUSED,
  }
}

/** What a probe of `doc.get` shows of the actor's `403` on `sibling`, which the owner was served. */
function shown(
  method: Verb,
  probed: unknown,
  sibling: string,
  refused: unknown,
  { answer = SERVED, served = refused }: { answer?: string; served?: unknown } = {},
) {
  const probe = { ...factOf('p', ACTOR!, method, 'doc.get', probed, 200), responseBody: answer }
  assert.equal(protocolCallOf(probe)?.opId, 'trpc:doc.get', 'the probe is read as a tRPC call')
  const facts = new Map(
    [
      factOf('x0', ACTOR!, method, sibling, refused, 403),
      factOf('x1', OWNER!, method, sibling, served, 200),
    ].map(f => [f.exchangeId, f]),
  )
  const rows = wireSummariesOf(
    [...facts].map(([id, f]) => ({
      ...{ id, forkId: CANONICAL_UNIVERSE, origin: ORIGIN, method, status: f.status },
      ...{ pathAndQuery: f.path, personaHandle: f.actorPersona },
      ...{ requestHeaders: JSON_TYPE, requestBody: f.requestBody },
      ...{ responseHeaders: JSON_TYPE, responseBody: f.responseBody },
    })),
  )
  const lead = { origin: ORIGIN, method, pathTemplate: '/api/trpc/doc.get' }
  const observedDenials = siblingFactIndexOf({
    ...{ identities: new Map(), rows, flips: authorityFlipReader(rows) },
    routes: ['doc.get', sibling].map(name => ({
      ...{ origin: ORIGIN, method, pathTemplate: `/api/trpc/${name}` },
    })),
    personas: new Map([ACTOR, OWNER].map(handle => [handle!, { tenantRef: 'tenant-a' }])),
    readExchange: id => facts.get(id) ?? null,
  })(lead)
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: [probe],
    personas: [ACTOR, OWNER].map(handle => ({
      handle: handle!,
      tenantRef: 'tenant-a',
      role: null,
    })),
    claims: { probe: 'p', controls: [], anonControls: [], transcript: null },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  return {
    indexed: observedDenials.filter(d => d.kind === 'object_denial').length,
    scopes: shownSiblingsOf({ lead, snapshot, observedDenials }).denials.map(d => d.scope),
    denied: probeObjectSiblingDenied(observedDenials, snapshot, lead),
  }
}
const SAME = { indexed: 1, scopes: ['same_object'], denied: true }
const NONE = { indexed: 1, scopes: [], denied: false }

describe('a tRPC sibling refusal of an object named by a plain key', () => {
  for (const [name, input, other] of [
    ['a slug', { slug: 'plan' }, { slug: 'budget' }],
    ['a bare scalar', 'plan', 'budget'],
    ['an id inside an input object', { target: { id: '5' } }, { target: { id: '6' } }],
    ['an id', { id: '5' }, { id: '6' }],
  ] as const)
    for (const method of ['GET', 'POST'] as const) {
      test(`TP: ${method}, ${name}: it is on the probed object`, () => {
        assert.deepEqual(shown(method, input, 'doc.history', input), SAME)
      })
      test(`CLEAN: ${method}, ${name}: another object is not`, () => {
        assert.deepEqual(shown(method, input, 'doc.history', other), NONE)
      })
    }

  test('CLEAN: the same text in another namespace, or under another key, is another object', () => {
    for (const method of ['GET', 'POST'] as const) {
      assert.deepEqual(shown(method, { slug: 'plan' }, 'team.get', { slug: 'plan' }), NONE)
      assert.deepEqual(shown(method, { slug: 'plan' }, 'doc.history', { tag: 'plan' }), NONE)
    }
  })
})

describe('a tRPC sibling refusal of an object named by an id, with plain fields beside it', () => {
  for (const method of ['GET', 'POST'] as const) {
    test(`CLEAN: ${method}: the same id beside another container slug is another object`, () => {
      const probed = { id: '5', orgSlug: 'a' }
      assert.deepEqual(shown(method, probed, 'doc.rename', { id: '5', orgSlug: 'b' }), NONE)
      assert.deepEqual(shown(method, probed, 'doc.rename', { docId: '5', orgSlug: 'b' }), NONE)
    })

    test(`CLEAN: ${method}: another text beside the same id fails closed, as a container would`, () => {
      const probed = { id: '5', text: 'A' }
      assert.deepEqual(shown(method, probed, 'doc.rename', { id: '5', text: 'B' }), NONE)
      assert.deepEqual(shown(method, probed, 'doc.rename', { docId: '5', text: 'B' }), NONE)
    })

    test(`TP: ${method}: the same id beside an equal plain key, or one only one call sends, matches`, () => {
      const probed = { id: '5', orgSlug: 'a' }
      for (const refused of [
        { id: '5', orgSlug: 'a' },
        { docId: '5', orgSlug: 'a' },
        { id: '5' },
        { id: '5', text: 'B' },
      ])
        assert.deepEqual(shown(method, probed, 'doc.rename', refused), SAME)
      assert.deepEqual(shown(method, { id: '5' }, 'doc.rename', probed), SAME)
    })

    test(`TP: ${method}: the id of a parent the probe's answer states, unless a plain key differs`, () => {
      const answer = '{"result":{"data":{"id":"5","projectId":"7"}}}'
      const refused = { projectId: '7', text: 'A' }
      const parent = { indexed: 1, scopes: ['parent_object'], denied: false }
      const probed = { id: '5', text: 'A' }
      assert.deepEqual(shown(method, probed, 'doc.list', refused, { answer }), parent)
      const other = { ...refused, projectId: '8' }
      assert.deepEqual(shown(method, probed, 'doc.list', other, { answer }), NONE, 'CLEAN')
      const differs = { ...refused, text: 'B' }
      assert.deepEqual(shown(method, probed, 'doc.list', differs, { answer }), NONE, 'CLEAN')
    })

    test(`TP: ${method}: a slug still names the object when the sibling sends its id too`, () => {
      const refused = { id: '5', slug: 'plan' }
      assert.deepEqual(shown(method, { slug: 'plan' }, 'doc.rename', refused), SAME)
      assert.deepEqual(shown(method, { slug: 'budget' }, 'doc.rename', refused), NONE, 'CLEAN')
    })

    test(`CLEAN: ${method}: another id, or the same one in another container, is another object`, () => {
      for (const [probed, refused] of [
        [
          { id: '5', text: 'A' },
          { id: '6', text: 'A' },
        ],
        [
          { id: '5', orgId: '1' },
          { id: '5', orgId: '2' },
        ],
        [
          { id: '5', org: { id: '1' } },
          { id: '5', org: { id: '2' } },
        ],
      ])
        assert.deepEqual(shown(method, probed, 'doc.rename', refused), NONE)
    })

    test(`CLEAN: ${method}: within one procedure another text may be what was refused`, () => {
      const [refused, served] = [
        { id: '5', text: 'B' },
        { id: '5', text: 'C' },
      ]
      const unpaired = { indexed: 0, scopes: [], denied: false }
      assert.deepEqual(shown(method, { id: '5' }, 'doc.rename', refused, { served }), unpaired)
    })
  }
})
