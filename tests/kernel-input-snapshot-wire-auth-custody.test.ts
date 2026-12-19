/**
 * KIS replay fidelity for the broker wire-auth custody plane on `access_control` capsules: when the host projected
 * `wireAuthCustody`, the RBAC kernel keys principals on its run-scoped HMAC atoms (header plane scrubbed), so capture
 * -> sanitize -> persist -> hydrate must keep the plane or a live verdict cannot replay.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  KIS_RECORD_CODEC,
  type KernelInputSnapshotV1,
  recordKernelCall,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_kiscustody0a1b2c3d4e5f60718'
const PATH = '/api/projects/p_owner_99'

const hmac = (c: string) => c.repeat(64) as WireBindingHmac
const custodyOf = (persona: string | null, atom: string | null): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: atom ? [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(atom) }] : [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      persona && atom
        ? { kind: 'persona', personaHandle: persona, atomHmacs: [hmac(atom)] }
        : { kind: 'unbound' },
  },
})

type ExSeed = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
/** Scrubbed header plane, no credential fingerprint: the custody atoms are the only principal identity. */
const member = (o: ExSeed): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { cookie: 'sid=[REDACTED]' },
  wireAuthCustody: custodyOf('org-a:member', 'b'),
  ...o,
})
const owner = (o: ExSeed): IntraTenantRbacExchange =>
  member({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    wireAuthCustody: custodyOf('org-a:owner', 'a'),
    ...o,
  })

function custodySiblingDenialInput(): IntraTenantRbacInput {
  const get = (o: Omit<ExSeed, 'method' | 'path'>) => ({ method: 'GET', path: PATH, ...o })
  const put = (o: Omit<ExSeed, 'method' | 'path'>) => ({
    method: 'PUT',
    path: `${PATH}/settings`,
    ...o,
  })
  return inputWithWireText({
    probeExchange: member(
      put({
        exchangeId: 'probe',
        seq: 6,
        requestBody: { title: MARK },
        status: 200,
        responseJson: { ok: true, id: 'p_owner_99' },
      }),
    ),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${PATH}/settings`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'p_owner_99',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: owner(
      put({
        exchangeId: 'priv',
        seq: 4,
        requestBody: { title: 'owner-set' },
        status: 200,
        responseJson: { ok: true, id: 'p_owner_99' },
      }),
    ),
    beforeReadExchange: owner(
      get({
        exchangeId: 'before',
        seq: 5,
        status: 200,
        responseJson: { id: 'p_owner_99', title: 'owner-set' },
      }),
    ),
    afterReadExchange: owner(
      get({
        exchangeId: 'after',
        seq: 7,
        status: 200,
        responseJson: { id: 'p_owner_99', title: MARK },
      }),
    ),
    anonExchanges: [
      member(
        put({
          exchangeId: 'anon',
          seq: 8,
          requestBody: { title: 'owner-set' },
          status: 401,
          responseJson: { error: 'unauthorized' },
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
          requestHeaders: {},
          wireAuthCustody: custodyOf(null, null),
        }),
      ),
    ],
    transcript: [
      owner(
        get({
          exchangeId: 'owner_sib',
          seq: 1,
          status: 200,
          responseJson: { id: 'p_owner_99', title: 'seed' },
        }),
      ),
      member(
        get({
          exchangeId: 'member_sib',
          seq: 2,
          status: 403,
          responseJson: { error: 'forbidden' },
        }),
      ),
      member({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  })
}

/** The persisted capsule exactly as `saveKernelInputSnapshot` writes it and replay reads it back. */
function persisted(input: IntraTenantRbacInput): KernelInputSnapshotV1 {
  const captured = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
    opId: 'PUT /api/projects/settings',
  })
  const json = JSON.stringify(
    recordKernelCall({ ...sanitizeKernelInputSnapshot(captured), codec: KIS_RECORD_CODEC }),
  )
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed, 'persisted capsule parses')
  return parsed
}

test('custody-keyed RBAC verdict replays confirmed after capture -> persist -> hydrate', () => {
  const input = custodySiblingDenialInput()
  const live = evaluateIntraTenantRbac(input)
  assert.equal(live.confirmed, true, `fixture must confirm live: ${live.rejectedBy} ${live.reason}`)

  const snapshot = persisted(input)
  assert.equal(snapshot.verdict.confirmed, true)
  const hydrated = hydrateIntraTenantRbacInput(snapshot)
  assert.deepEqual(hydrated.probeExchange.wireAuthCustody, input.probeExchange.wireAuthCustody)
  assert.deepEqual(
    hydrated.privilegedControlExchange?.wireAuthCustody,
    input.privilegedControlExchange?.wireAuthCustody,
  )
  assert.deepEqual(
    hydrated.anonExchanges?.[0]?.wireAuthCustody,
    input.anonExchanges?.[0]?.wireAuthCustody,
  )
  const replayed = evaluateSnapshot(snapshot)
  assert.equal(
    replayed?.confirmed,
    true,
    `replay must reproduce the live verdict: ${replayed?.rejectedBy} ${replayed?.reason}`,
  )
})

test('a capsule that lost the custody plane cannot reproduce the custody-keyed verdict (pin is load-bearing)', () => {
  const snapshot = persisted(custodySiblingDenialInput())
  const stripped: KernelInputSnapshotV1 = {
    ...snapshot,
    facts: snapshot.facts.map(({ wireAuthCustody: _drop, ...f }) => f),
  }
  assert.notEqual(evaluateSnapshot(stripped)?.confirmed, true)
})
