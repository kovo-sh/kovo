/**
 * Rung-1 (<5s, $0, no network): three Tier 2 review inputs.
 *   1. a lone `403` of the probe actor on an object-free read of any collection reaches the case file, though no
 *      other persona sent that request; whatever may be another object, a lapsed session, a missing token, a passing
 *      refusal or somebody else's refusal stays out;
 *   2. the role rule accepts the application's own identity answer, as the wire reading guide does;
 *   3. a record without a group, visible by one shared rule, is told apart from a sibling that excludes a class;
 *   4. a form filled in from another user's record is no form default.
 * Parts 2 to 4 pin what the reviewer is told; whether the live model obeys is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  shownDenialKeysOf,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  ADJUDICATION_FACT_SPECS,
  WIRE_READING_GUIDE,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  isRestrictedOnWire,
  rankingReadsOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const RECORD = '/api/records/5'
const LEAD = { origin: ORIGIN, method: 'GET', pathTemplate: '/api/records/{recordId}' }
const TENANTS = new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }]))
const ROUTES = [
  ...[LEAD.pathTemplate, '/api/records', '/api/invoices', '/api/invoices/{invoiceId}'],
  '/graphql',
].flatMap(pathTemplate => ['GET', 'POST'].map(method => ({ origin: ORIGIN, method, pathTemplate })))

interface Hit {
  readonly who: string
  readonly path: string
  readonly status: number
  readonly method?: string
}
const hit = (who: string, path: string, status: number, method = 'GET'): Hit => ({
  ...{ who, path, status, method },
})
const factOf = ({ who, path, status, method = 'GET' }: Hit, exchangeId: string): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
  ...{ actorPersona: who, actorTenant: 'tenant-a', responseHeaders: {} },
  ...{ responseBody: '{"ok":true}', stateUniverse: { kind: 'canonical' } },
})

const capsuleOf = (beside: readonly Hit[] = []): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, canaries: [], policyPremise: null },
  facts: [hit(ACTOR, RECORD, 200), ...beside].map((h, i) => factOf(h, i === 0 ? 'p' : `b${i}`)),
  personas: [...TENANTS].map(([handle, { tenantRef }]) => ({
    ...{ handle, tenantRef, role: 'member' },
  })),
  claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
})

/** What the reviewers are shown of `hits`, through the production index, selector and projection. */
function shownOf(hits: readonly Hit[]) {
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`)]))
  const rows = hits.map((h, wireSeq): RunWireSummary => {
    const id = `x${wireSeq}`
    const row = {
      ...{ origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path, status: h.status },
      ...{ personaHandle: h.who, requestHeaders: {}, requestBody: undefined },
    }
    const wire = decodedWireOf({ ...row, responseBody: '{"ok":true}', responseHeaders: {} })
    assert.ok(wire !== null)
    const at = { id, wireSeq, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
    return { ...wire, ...at, ...row, status: h.status }
  })
  const observedDenials = siblingFactIndexOf({
    identities: new Map(),
    ...{ rows, routes: ROUTES, personas: TENANTS, flips: authorityFlipReader(rows) },
    readExchange: id => facts.get(id) ?? null,
  })(LEAD)
  const input = { lead: LEAD, snapshot: capsuleOf(), observedDenials }
  const doc = defenseCaseDocOf({
    ...{ ...input, secrets: [] },
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  return {
    ...{ doc, text: projectDefenseCaseFile(doc), span: spanClaimProbeOf(doc) },
    keys: shownDenialKeysOf(input),
  }
}

describe('1. a lone refusal of the probe actor', () => {
  const LONE = hit(ACTOR, '/api/records', 403)

  test('TP: an object-free 403 on the probed collection is shown without any other persona', () => {
    const { doc, text, span, keys } = shownOf([LONE])
    const [denial, ...more] = doc.observedDenials
    assert.ok(denial !== undefined && more.length === 0)
    assert.equal(denial.operation, 'GET /api/records')
    assert.deepEqual(
      [denial.refusedParty, denial.scope, denial.outcome, denial.refused.status, denial.served],
      ['self', 'collection_or_role', 'refused', 403, 'none'],
    )
    assert.deepEqual(denial.refused.party, doc.actor)
    assert.match(text, /^unpaired object-free refusals \(host-recorded wire/m)
    assert.match(text, /path="\/api\/records" status=403 refused_party=self$/m)
    assert.ok(!text.includes('another persona was served'), 'no serve is claimed')
    assert.ok(!/^ {4}served:/m.test(text), 'and none is made up')
    assert.deepEqual(
      span?.probedObjectDenials,
      doc.observedDenials,
      'the span check reads the same',
    )
    assert.equal(keys.length, 1)
  })

  test('a serve to another persona still pairs, under the same evidence key', () => {
    const { doc, text, keys } = shownOf([LONE, hit(OWNER, '/api/records', 200)])
    assert.equal(doc.observedDenials.length, 1)
    assert.notEqual(doc.observedDenials[0]!.served, 'none')
    assert.match(text, /^object-free refusals \(/m)
    assert.ok(!text.includes('unpaired object-free refusals'))
    assert.deepEqual(keys, shownOf([LONE]).keys)
  })

  test('TP: one on another collection is shown alike: it is a fact about the same credential', () => {
    const { doc, text } = shownOf([hit(ACTOR, '/api/invoices', 403)])
    assert.deepEqual(
      doc.observedDenials.map(d => [d.operation, d.refusedParty, d.scope, d.served]),
      [['GET /api/invoices', 'self', 'collection_or_role', 'none']],
    )
    assert.ok(!text.includes(' denial=D'), 'an acquittal owes it no answer')
  })

  test('CLEAN: every lone refusal that may mean something else stays out', () => {
    const cases: readonly (readonly [string, readonly Hit[]])[] = [
      ['a lapsed session', [hit(ACTOR, '/api/records', 401)]],
      ['a missing route', [hit(ACTOR, '/api/records', 404)]],
      ['an object that may not exist', [hit(ACTOR, '/api/invoices/5', 403)]],
      ['a query that may name an object', [hit(ACTOR, '/api/records?owner=1', 403)]],
      ['a write that may lack its token', [hit(ACTOR, '/api/records', 403, 'POST')]],
      ['another persona', [hit(OWNER, '/api/records', 403)]],
      ['a passing refusal', [LONE, hit(ACTOR, '/api/records', 200)]],
    ]
    for (const [name, hits] of cases) assert.deepEqual(shownOf(hits).doc.observedDenials, [], name)
  })

  test('the wire rank reads the same lone refusal, and invents no peer', () => {
    const snapshot = capsuleOf([LONE])
    const [probe, refusal] = snapshot.facts as [KisFact, KisFact]
    assert.deepEqual(rankingReadsOf(snapshot, probe), [refusal])
    assert.equal(isRestrictedOnWire(snapshot, probe), true)
    assert.equal(isRestrictedOnWire(capsuleOf(), probe), false)
  })
})

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const prompt = flat(defenseAttorneySystemPromptOf())
const has = (rules: readonly string[]): void => {
  for (const rule of rules) assert.ok(prompt.includes(rule), rule)
}

test("2. the role rule and the reading guide both accept the application's own identity answer", () => {
  assert.ok(flat(WIRE_READING_GUIDE).includes('a response body that states its role'))
  has([
    'an application role, rank or tier the wire does not establish for this actor, the label MUST be INSUFFICIENT_EVIDENCE',
    "The application's own answer to this actor on a read of its own identity (e.g. a profile or session read that states " +
      'its role) establishes that role on the wire.',
  ])
})

test('3. a shared unassigned-record rule acquits; an explicit exclusion by a sibling still convicts', () => {
  has([
    'A record assigned to no group is a different case from an actor without one.',
    'share one rule that such unassigned records are visible, serving one is INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    "only loops over the record's groups and falls through when there are none restricts no class and contradicts nothing",
    'A sibling helper, query or owner rule for this resource that explicitly excludes this actor ' +
      'class, or records of an owner class (e.g. a role check that withholds the records of higher-ranked ' +
      'owners), is a contradicting restriction, whether or not the record has a group.',
    // The rule for an actor without a group stands beside it.
    "having no group to filter by is a missing scope, not a permission to read every group's records.",
  ])
})

test('4. a form filled in from the scoped record of another user or department is no form default', () => {
  has([
    "Form values filled in from a scoped record of another user or department are that record's data, never " +
      'public_lookup_or_form_defaults.',
  ])
  const { means, convicts } =
    ADJUDICATION_FACT_SPECS.executedBranchData.values.public_lookup_or_form_defaults
  assert.ok(means.includes('static form defaults'), 'the fact itself admits static defaults only')
  assert.equal(convicts, 'never')
})
