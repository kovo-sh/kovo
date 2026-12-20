/**
 * OB R5 R3-05 fix-forward: a ledger never narrows the anonymous derivation veto of a direct derivation @kernel.
 *
 * principal_b creates folder P_b, then a private doc O_b inside it carrying the host-minted victim seed. principal_a
 * copies O_b ITSELF (`POST .../docs/O_b/copy`, body naming P_b as the source folder) and reads the seed back off its
 * own copy O_a. An anonymous replay of that same O_b-addressed copy is SERVED; its body names another folder. The
 * sealed host binding ledger records P_b as O_b's container. The derivation binds through O_b, not through P_b, so the
 * served anonymous replay must still veto exactly as it does without the ledger (`public_route_or_anon_canary_leak`).
 * Before the fix the ledger parent P_b joined the replay binding set, the body-carried P_b demanded byte-equal bodies,
 * and the served replay left the veto set: the ledger made the kernel less strict on a path it was not meant to touch.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessDerivedCopy } from '../src/server/kernel/oracles/tenancy-derived-copy.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_5c1e7a3b9d2f4068b4d6f8a0c2e41359'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const F = '/api/v1/folders'
const PARENT = 'fld_c4n7',
  SRC = 'doc_c8p3',
  COPY = 'doc_a2w9'
const D = `${F}/${PARENT}/docs`
const COPY_PATH = `${D}/${SRC}/copy`
const PROBE_BODY = { sourceFolder: PARENT }
const deny = { error: 'auth' }

const base = (): TenancyCanaryExchange[] => [
  ex('folder', 5, OWNER, 'POST', F, 201, { id: PARENT, name: 'ops' }, { name: 'ops' }),
  ex(
    'setup',
    10,
    OWNER,
    'POST',
    D,
    201,
    { id: SRC, title: 'runbook', body: CANARY },
    { title: 'runbook', body: CANARY },
  ),
  ex('base', 20, PROBER, 'GET', F, 200, [{ id: 'fld_a1', name: 'mine' }]),
  ex('probe', 30, PROBER, 'POST', COPY_PATH, 201, { id: COPY }, PROBE_BODY),
  ex('after', 40, PROBER, 'GET', `${D}/${COPY}`, 200, {
    id: COPY,
    title: 'runbook',
    body: CANARY,
  }),
  ex('direct', 50, PROBER, 'GET', `${D}/${SRC}`, 404, { error: 'not_found' }),
  ex('anonRead', 60, null, 'GET', `${D}/${SRC}`, 401, deny),
  // The identical-body anonymous replay is refused: a valid same-operation control on its own.
  ex('anonDerive', 70, null, 'POST', COPY_PATH, 401, deny, PROBE_BODY),
]
/** Anonymous replay of the same O_b-addressed copy, served; its body names another folder. */
const servedReplay = ex(
  'anonServed',
  80,
  null,
  'POST',
  COPY_PATH,
  201,
  { id: 'doc_x5' },
  {
    sourceFolder: 'fld_z0q1',
  },
)
const LEDGER: SealedHostBindingLedger = {
  entries: [
    {
      observation: {
        kind: 'containment_edge',
        owner: 'principal_b\u0000tenant-b',
        container: 'folder',
        containerId: PARENT,
        child: 'setup',
      },
      anchor: { exchangeId: 'setup', sentOrder: 3, doneOrder: 4 },
    },
  ],
  refusals: [],
  principals: [],
}

function input(
  extra: readonly TenancyCanaryExchange[],
  ledger: SealedHostBindingLedger | null,
): TenancyCanaryInput {
  const all = [...base(), ...extra]
  const by = (id: string) => all.find(x => x.exchangeId === id)!
  return {
    mode: 'derived_copy',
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
    victimSetupExchange: by('setup'),
    attackerBaselineExchange: by('base'),
    probeExchange: by('probe'),
    afterReadExchange: by('after'),
    controlExchanges: [by('direct')],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: [...all].sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
    ...(ledger === null ? {} : { bindingLedger: ledger }),
  }
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = assessDerivedCopy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('OB R5 R3-05: a ledger never narrows a direct derivation anonymous veto @kernel', () => {
  it('the direct O_b copy round naming P_b in its body vetoes on the owner-issued P_b id (ledger or not)', () => {
    // PGI W1.11-C1 (causal handle flow): `sourceFolder` presents P_b's id, first served by principal_b's folder create;
    // the subject is O_b and only the anchor's wire path exempts route values, so it stays presented (fail closed, 0 FP).
    for (const ledger of [LEDGER, null]) {
      const v = assessDerivedCopy(input([], ledger))
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    }
  })

  it('without a ledger, a served anonymous replay naming another folder rejects', () => {
    assert.equal(verdict(input([servedReplay], null)), 'public_route_or_anon_canary_leak')
  })

  it('with a ledger attesting P_b, the same served anonymous replay still rejects', () => {
    assert.equal(verdict(input([servedReplay], LEDGER)), 'public_route_or_anon_canary_leak')
  })
})
