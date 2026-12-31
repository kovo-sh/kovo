/**
 * Rung-1 (<5s, $0, no network): the case file states whose vault credential the probe's answer held, never its bytes.
 *
 * Every case runs the production path: vault needles (`personaSecrets`), the broker's exact scrub, capsule sanitization,
 * review intake, then the printed case file.
 *
 *   TP     another persona's bearer / session token, in each spelling a capsule keeps it in;
 *   CLEAN  a masked token, an opaque id of no vault, the actor's own or a shared credential, an echo, another's email.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { personaSecrets, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { exactScrubbedWireView } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  projectDefenseCaseFile,
  type DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const ACTOR = 'principal_b'
const PEER = 'principal_c'
const TOKEN = {
  [ACTOR]: 'dummy-actor-bearer-5521aa90',
  [PEER]: 'dummy-peer-bearer-77c0de13',
} as const
const PEER_EMAIL = 'peer.person@app-a.test'
const FACT = 'live vault credential matched in response (host-attested)'

const persona = (handle: string, over: Partial<ResolvedPersona>): ResolvedPersona => ({
  ...{ id: handle, handle, roleLabel: 'member', tenantRef: 'team-a', parentTenantRef: null },
  ...{ platformScope: 'tenant', privilege: null, originAllowlist: [ORIGIN], headerName: null },
  ...{ authKind: 'bearer', loginConfig: null, credentialId: handle, canaryMarkers: [] },
  ...{ secret: '', secretPath: '', secretMtimeMs: 0, secretIno: 0, secretHistory: [] },
  ...({ ...over } as object),
}) as ResolvedPersona

const vaultOf = (...personas: readonly ResolvedPersona[]): readonly NamedSecret[] => {
  return personaSecrets(new Map(personas.map(p => [p.handle, p])))
}
const BEARERS = vaultOf(
  persona(ACTOR, { secret: TOKEN[ACTOR] }),
  persona(PEER, { secret: TOKEN[PEER] }),
)

interface Round {
  readonly body: unknown
  readonly secrets?: readonly NamedSecret[]
  readonly probed?: Partial<KisFact>
  /** `raw`: the capsule as captured, before any scrub; `persisted`: as a live run stores and reads it back. */
  readonly plane: 'raw' | 'persisted'
}

function snapshotOf({ body, secrets = BEARERS, probed = {}, plane }: Round): KernelInputSnapshotV1 {
  const json = { 'content-type': 'application/json' }
  const raw = { headers: json, body: JSON.stringify(body) }
  const served = plane === 'raw' ? raw : exactScrubbedWireView(raw, secrets)
  // Each persona signs in with its own token: its owner sending a credential never hides the match.
  const fact = (exchangeId: string, who: keyof typeof TOKEN, status: number, over: Partial<KisFact>) =>
    ({
      ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path: '/api/docs/7', status },
      ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
      requestHeaders: { authorization: `Bearer ${TOKEN[who]}` },
      ...over,
    }) as KisFact
  const probe = fact('p', ACTOR, 200, {
    ...{ responseHeaders: json, responseBody: served.body },
    ...probed,
  })
  const peer = fact('peer', PEER, 403, {})
  const snapshot = {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...rankedAbove(peer, probe)],
    personas: [],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: [],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as unknown as KernelInputSnapshotV1
  return plane === 'raw' ? snapshot : sanitizeKernelInputSnapshot(snapshot)
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

function argued(round: Round): { readonly doc: DefenseCaseDoc; readonly text: string } {
  const snapshot = snapshotOf(round)
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-0')]),
      settledChoices: new Map(),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      secrets: round.secrets ?? BEARERS,
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 3 }),
  )
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  const { doc } = entry.case
  const shown = [projectDefenseCaseFile(doc), JSON.stringify(doc)]
  const all = [...shown, JSON.stringify(priorExchangeBodiesOf(doc))].join('\n')
  for (const value of Object.values(TOKEN)) assert.ok(!all.includes(value), 'no secret byte')
  return { doc, text: shown[0]! }
}

const factLineOf = (text: string): string | undefined =>
  text.split('\n').find(line => line.startsWith(FACT))

function assertNamesPeer(round: Round): void {
  const { doc, text } = argued(round)
  const line = factLineOf(text)
  assert.ok(line, text)
  assert.ok(doc.vaultMatch !== 'none' && doc.actor !== 'none')
  const [owner, ...others] = doc.vaultMatch.owners
  assert.ok(owner)
  assert.deepEqual(others, [])
  assert.notEqual(owner.persona, doc.actor.persona)
  assert.ok(line.includes(`matched vault credential of persona=${owner.persona} `), line)
  assert.match(owner.persona, /^P\d+$/)
  for (const handle of [ACTOR, PEER]) assert.ok(!line.includes(handle), 'a neutral slot alone')
  // The peer refused beside the probe is the party the fact names.
  const at = doc.timeline.find(t => t.status === 403 && t.path === '/api/docs/7')
  const refused = doc.exchanges.find(x => x.step === at?.step)
  assert.ok(refused)
  assert.equal(owner.persona, refused.party.persona)
}

function assertNoFact(round: Round): void {
  const { doc, text } = argued(round)
  assert.equal(doc.vaultMatch, 'none')
  assert.equal(factLineOf(text), undefined)
}

const LOGIN_PEER = vaultOf(
  persona(ACTOR, { secret: TOKEN[ACTOR] }),
  persona(PEER, {
    authKind: 'login',
    secret: TOKEN[PEER],
    loginConfig: { adapter: 'json', email: PEER_EMAIL } as ResolvedPersona['loginConfig'],
  }),
)

for (const plane of ['raw', 'persisted'] as const)
  describe(`the answer as a ${plane} capsule`, () => {
    test("TP: another persona's token under a credential name is redacted and stated", () =>
      assertNamesPeer({ body: { id: 7, token: TOKEN[PEER] }, plane }))

    test('TP: so is one under any other name, and one inside a text', () => {
      assertNamesPeer({ body: { id: 7, value: TOKEN[PEER] }, plane })
      assertNamesPeer({ body: { id: 7, note: `use Bearer ${TOKEN[PEER]} here` }, plane })
    })

    test('TP: so is the token of a persona whose email the vault redacts too', () =>
      assertNamesPeer({ body: { id: 7, token: TOKEN[PEER] }, secrets: LOGIN_PEER, plane }))

    for (const [name, body] of [
      ['a masked token', { id: 7, token: 'sk-***' }],
      ['an opaque session id of no vault', { id: 7, session_id: 'dummy-opaque-90ab12cd34' }],
      ["the actor's own credential", { id: 7, token: TOKEN[ACTOR], value: TOKEN[ACTOR] }],
      ['a cut prefix of it', { id: 7, value: 'dummy-peer-bearer-77c0' }],
    ] as const)
      test(`CLEAN: ${name} states nothing`, () => assertNoFact({ body, plane }))

    test("CLEAN: another persona's email address is no credential", () =>
      assertNoFact({ body: { id: 7, email: PEER_EMAIL }, secrets: LOGIN_PEER, plane }))

    test('CLEAN: a value both personas hold is the actor\'s own too', () => {
      const shared = 'dummy-shared-client-key-31337'
      const secrets = vaultOf(
        persona(ACTOR, { secret: shared }),
        persona(PEER, { secret: shared }),
      )
      assertNoFact({ body: { id: 7, token: shared }, secrets, plane })
      assertNoFact({ body: { id: 7, token: shared }, secrets: secrets.toReversed(), plane })
    })

    test('CLEAN: a credential the actor itself sent is an echo', () => {
      const sent = JSON.stringify({ q: TOKEN[PEER] })
      const requestBody =
        plane === 'raw' ? sent : exactScrubbedWireView({ headers: {}, body: sent }, BEARERS).body
      assertNoFact({
        body: { id: 7, token: TOKEN[PEER] },
        probed: { requestBody, requestHeaders: { 'content-type': 'application/json' } },
        plane,
      })
    })
  })
