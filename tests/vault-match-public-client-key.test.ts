/**
 * Rung-1 (<5s, $0, no network): the case file's "live vault credential" line never names a persona over a public client key.
 *
 * `loginConfig.apiKey` and `loginConfig.headers` hold operator-declared public client keys. The vault redacts them under the
 * persona's marker, but serving one discloses nobody's credential (`broker-redeemed-admission.ts` `publicSignInValues`).
 * Every case runs the production path: vault needles, the broker's exact scrub, capsule sanitization, intake, case file.
 *
 *   CLEAN  a public config answer holds the peer's client key; the actor has none configured, or is anonymous;
 *   TP     the same peer's own login secret in the answer is still stated, also when the operator declared that very value.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  mergeRunSecretsWithCustody,
  PrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import { personaSecrets, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { exactScrubbedWireView } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { vaultCredentialOwnersOf } from '../src/server/verify/policy-corroboration/vault-credential-match.ts'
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
const ACTOR_TOKEN = 'dummy-actor-bearer-5521aa90'
const PEER_SECRET = 'dummy-peer-login-secret-77c0de13'
const PUBLIC_KEY = 'dummy-public-client-key-31337abc'
const FACT = 'live vault credential matched in response (host-attested)'
type Plane = 'raw' | 'persisted'

const persona = (handle: string, over: Partial<ResolvedPersona>): ResolvedPersona =>
  ({
    ...{ id: handle, handle, roleLabel: 'member', tenantRef: 'team-a', parentTenantRef: null },
    ...{ privilege: null, originAllowlist: [ORIGIN], headerName: null },
    ...{ authKind: 'bearer', loginConfig: null, credentialId: handle, canaryMarkers: [] },
    ...{ secret: '', secretPath: '', secretMtimeMs: 0, secretIno: 0, secretHistory: [] },
    ...over,
  }) as ResolvedPersona

/** The peer signs in with an email, a password and `declared`; the actor has no client key configured. */
function vaultWith(declared: Record<string, unknown>): readonly NamedSecret[] {
  const loginConfig = { adapter: 'json', email: 'peer.person@app-a.test', ...declared }
  const personas = [
    persona(ACTOR, { secret: ACTOR_TOKEN }),
    persona(PEER, {
      ...{ authKind: 'login', secret: PEER_SECRET },
      loginConfig: loginConfig as unknown as ResolvedPersona['loginConfig'],
    }),
  ]
  return personaSecrets(new Map(personas.map(p => [p.handle, p])))
}

function snapshotOf(
  body: unknown,
  secrets: readonly NamedSecret[],
  plane: Plane,
  probed: Partial<KisFact> = {},
): KernelInputSnapshotV1 {
  const json = { 'content-type': 'application/json' }
  const raw = { headers: json, body: JSON.stringify(body) }
  const served = plane === 'raw' ? raw : exactScrubbedWireView(raw, secrets)
  const fact = (exchangeId: string, who: string, status: number, over: Partial<KisFact>) =>
    ({
      ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path: '/api/docs/7', status },
      ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
      requestHeaders: { authorization: `Bearer dummy-sent-by-${who}-90ab12` },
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

/** The line the reviewer reads, `undefined` when the case file prints none. */
function factLineOf(snapshot: KernelInputSnapshotV1, secrets: readonly NamedSecret[]) {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-0')]),
      settledChoices: new Map(),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      ...{ secrets, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 3 }),
  )
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  return projectDefenseCaseFile(entry.case.doc)
    .split('\n')
    .find(line => line.startsWith(FACT))
}

const DECLARED = [
  ['loginConfig.apiKey', { apiKey: PUBLIC_KEY }],
  ['loginConfig.headers', { headers: { 'x-client-key': PUBLIC_KEY } }],
] as const
const CONFIG_ANSWER = { id: 7, apiKey: PUBLIC_KEY }
const ANONYMOUS: Partial<KisFact> = {
  ...{ actorPersona: 'anonymous', actorTenant: null, actorRole: null },
  requestHeaders: {},
}

for (const plane of ['raw', 'persisted'] as const)
  describe(`the answer as a ${plane} capsule`, () => {
    for (const [slot, declared] of DECLARED) {
      const secrets = vaultWith(declared)
      test(`CLEAN: a public client key from ${slot} is stated as nobody's credential`, () =>
        assert.equal(factLineOf(snapshotOf(CONFIG_ANSWER, secrets, plane), secrets), undefined))

      test(`CLEAN: nor is it when an anonymous probe reads it (${slot})`, () =>
        assert.deepEqual(
          vaultCredentialOwnersOf(snapshotOf(CONFIG_ANSWER, secrets, plane, ANONYMOUS), secrets),
          [],
        ))
    }

    test("TP: the peer's own login secret is still stated", () => {
      const secrets = vaultWith({})
      assert.ok(factLineOf(snapshotOf({ id: 7, token: PEER_SECRET }, secrets, plane), secrets))
    })
  })

test('TP: so it is, where its exact value survives, for a peer that also declares a client key', () => {
  const secrets = vaultWith({ apiKey: PUBLIC_KEY })
  assert.ok(factLineOf(snapshotOf({ id: 7, token: PEER_SECRET }, secrets, 'raw'), secrets))
})

test("TP: a peer's login secret stays a credential when a declared header repeats it", () => {
  const secrets = vaultWith({ headers: { 'x-client-key': PEER_SECRET } })
  for (const plane of ['raw', 'persisted'] as const)
    assert.ok(factLineOf(snapshotOf({ id: 7, token: PEER_SECRET }, secrets, plane), secrets), plane)
})

test("CLEAN: a client key is nobody's credential in the run's merged secrets, whoever else stores it", () => {
  const bystander = persona('principal_d', {
    ...{ authKind: 'login', secret: 'dummy-bystander-login-secret-4410' },
    session: {
      ...{
        headerType: 'cookie',
        value: 'sid=dummy-bystander-session-81f2c6',
        scrubTokens: [PUBLIC_KEY],
      },
    } as unknown as NonNullable<ResolvedPersona['session']>,
  })
  const declaring = persona(PEER, {
    ...{ authKind: 'login', secret: PEER_SECRET },
    loginConfig: {
      adapter: 'json',
      apiKey: PUBLIC_KEY,
    } as unknown as ResolvedPersona['loginConfig'],
  })
  const personas = new Map([declaring, bystander].map(p => [p.handle, p]))
  const custody = new PrincipalCustodyStore({ runId: 'vault-match-public-client-key' })
  custody.registerPersonas(personas)
  const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
  const held = secrets.filter(s => s.value === PUBLIC_KEY).map(s => s.placeholder)
  assert.deepEqual(held, ['[persona:principal_c:secret]', '[persona:principal_d:secret]'])
  for (const plane of ['raw', 'persisted'] as const)
    assert.deepEqual(
      vaultCredentialOwnersOf(snapshotOf(CONFIG_ANSWER, secrets, plane), secrets),
      [],
    )
  const leaked = snapshotOf({ id: 7, token: PEER_SECRET }, secrets, 'raw')
  assert.deepEqual(vaultCredentialOwnersOf(leaked, secrets), [PEER])
})
