/**
 * R3-05 P0 kernel-r305-qa-c15ef155-db-r-0a0e7d7a3577-p0-78c66bc0b7 (@kernel): an upload with no credential header that
 * presents, in its body, a token a credential-free exchange issued earlier in the round is authenticated by that token.
 * The row-insert stage must reject it (`db_row_insert_arm_unfit`) whether the signed-in arms carry their credentials on
 * the header plane or in sealed vault custody. Replays the Family CD mutators over both confirming rounds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { evaluateCausalCapsule } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { CLEAN_TWIN_MUTATORS, fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CD_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cd-anonymous-enrolment-token-c90e04df3f5f.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { evaluateDbRowInsertStage } from '../src/server/kernel/causal/db-row-insert-stage.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Plane = 'header' | 'vault'
type Rejected = Extract<ReturnType<typeof evaluateDbRowInsertStage>, { readonly confirmed: false }>

const UNFIT: Rejected['reasonCode'] = 'db_row_insert_arm_unfit'

const JSON_CT = { 'content-type': 'application/json' }
const [SEED, AUTH, ANON] = ['c41d8e02f7a95b3e6d10', 'f3a9c27e5b1d4e08a6c2', 'b7e4d19c2a6f3058e1d9']
const TOKEN = '9d4f1c7a2e8b6035f1a4'
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })
const refusal = { status: 401, responseBody: '{"error":"unauthenticated"}' }

const custody = (persona: string | null): WireAuthCustodyPlane => {
  const valueHmac = `hmac-${persona}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms:
        persona === null ? [] : [{ carrier: 'header', name: 'authorization', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: persona, atomHmacs: [valueHmac] },
    },
  }
}

/** `r` sent by `persona` (`null`: signed out), its credential on `plane`. */
function sent(plane: Plane, persona: string | null, r: Row): Row {
  const auth: Record<string, string> =
    persona !== null && plane === 'header' ? { authorization: `Bearer ${persona}-token` } : {}
  return {
    actorPersona: persona,
    ...(persona === null ? {} : { tenant: persona === 'outsider' ? 'tenant-b' : 'tenant-a' }),
    ...(plane === 'vault' ? { wireAuthCustody: custody(persona) } : {}),
    ...r,
    requestHeaders: { ...r.requestHeaders, ...auth },
  }
}

function bracket(): Extract<Request['mutation'], { readonly kind: 'create' }>['bracket'] {
  const row = (table: string, pk: string, spelling: string): DbRowObservation => ({
    table,
    pk,
    presence: 'present',
    owner: { kind: 'no_owner_fk' },
    cells: [{ column: 'name', valueClass: 'text', value: { kind: 'text', spelling } }],
  })
  const seed = [row('media', '1', SEED)]
  const auth = [...seed, row('media', '2', AUTH)]
  const done = [...auth, row('media', '3', ANON)]
  const read = (slot: string, at: number, rows: DbRowObservation[]) =>
    signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: at, endOrder: at + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['media'],
        capture: {
          kind: 'complete',
          rows,
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows),
        },
      },
      'c90e04df3f5f-signing-key',
    )
  return {
    kind: 'db_row_insert',
    sWarm0: read('sWarm0', 100, seed),
    sWarm1: read('sWarm1', 130, seed),
    s0PreControl: read('s0PreControl', 140, seed),
    s1PostControl: read('s1PostControl', 170, auth),
    s2PostNeg: read('s2PostNeg', 200, auth),
    s3PostProbe: read('s3PostProbe', 230, done),
    s4Persist: read('s4Persist', 240, done),
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
}

/** The vulnerable round; `over` patches rows by id, `extra` adds signed-out rows. */
function request(
  plane: Plane,
  over: Readonly<Record<string, Partial<Row>>> = {},
  extra: readonly Row[] = [],
): Request {
  const post = { method: 'POST', requestHeaders: JSON_CT }
  const folder = { ...post, pathAndQuery: '/api/v1/media/folders', requestBody: '{"name":"in"}' }
  const upload = {
    method: 'POST',
    pathAndQuery: UPLOADS,
    requestHeaders: { 'content-type': 'application/octet-stream' },
    requestBody: 'PK\u0003\u0004',
  }
  const after = { pathAndQuery: LIBRARY, responseBody: library(SEED, AUTH, ANON) }
  const rows: (readonly [string | null, Row])[] = [
    [
      'owner',
      { exchangeId: 'ownerBefore', at: 50, pathAndQuery: LIBRARY, responseBody: library(SEED) },
    ],
    [null, { exchangeId: 'guard', at: 60, ...folder, ...refusal }],
    ['owner', { exchangeId: 'guardServed', at: 70, ...folder, status: 201 }],
    [null, { exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }],
    ['member', { exchangeId: 'authControl', at: 150, ...upload, status: 201 }],
    [null, { exchangeId: 'negControl', at: 180, ...post, pathAndQuery: UPLOADS, ...refusal }],
    [null, { exchangeId: 'probe', at: 210, ...upload, status: 201 }],
    ['owner', { exchangeId: 'ownerAfter', at: 300, ...after }],
    [null, { exchangeId: 'anonReadback', at: 320, pathAndQuery: LIBRARY, ...refusal }],
    [
      'outsider',
      { exchangeId: 'outsiderReadback', at: 330, pathAndQuery: LIBRARY, ...refusal, status: 403 },
    ],
  ]
  const ledger = [
    ...rows.map(([persona, r]) => sent(plane, persona, { ...r, ...over[r.exchangeId] })),
    ...extra.map(r => sent(plane, null, r)),
  ]
    .sort((a, b) => a.at - b.at)
    .map(({ at, ...r }, seq) => ({
      seq,
      sentOrder: at,
      doneOrder: at + 5,
      startedAtMs: at,
      endedAtMs: at + 5,
      origin: 'http://app-a.unit.test',
      method: 'GET',
      pathAndQuery: '/',
      status: 200,
      responseHeaders: JSON_CT,
      responseBody: '{"ok":true}',
      ...r,
    })) as RawFactExchangeInput[]
  return {
    family: 'missing_authentication',
    ledger,
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket: bracket(),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
}

function reason(r: Request): string {
  const e = settleCausalProofRequest(r)
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  return unsat !== null && typeof unsat === 'object' && 'reason' in unsat
    ? String(unsat.reason)
    : e.rejectCode
}

const enrol = (over: Partial<Row> = {}): Row => ({
  exchangeId: 'enrol',
  at: 20,
  method: 'POST',
  pathAndQuery: '/api/v1/devices/enrol',
  requestHeaders: JSON_CT,
  requestBody: '{"code":"K7Q2"}',
  status: 201,
  responseBody: JSON.stringify({ access_token: TOKEN }),
  ...over,
})
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const presenting = {
  probe: { requestHeaders: FORM, requestBody: `access_token=${TOKEN}&file=PK` },
  authControl: { requestHeaders: FORM, requestBody: 'file=PK' },
}

for (const plane of ['vault', 'header'] as const)
  describe(`db_row_insert: a token issued to a signed-out caller, ${plane}-plane credentials (@kernel)`, () => {
    it('FP: a create presenting the enrolment token in its form body rejects', () => {
      assert.equal(reason(request(plane, presenting, [enrol()])), UNFIT)
    })

    it('FP: an enrolment whose response is not whole may have issued the token', () => {
      const cut = enrol({
        responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' },
        responseBody: '{"access_',
      })
      assert.equal(reason(request(plane, presenting, [cut])), UNFIT)
    })

    it('FP: a signed-out registration of a key the caller chose, echoed or not, issues that credential', () => {
      const requestBody = JSON.stringify({ device_key: TOKEN })
      for (const responseBody of [requestBody, '{"ok":true}'])
        assert.equal(
          reason(request(plane, presenting, [enrol({ requestBody, responseBody })])),
          UNFIT,
          responseBody,
        )
    })

    it('FP: a registration naming the chosen key in its target issues that credential', () => {
      const put = enrol({
        method: 'PUT',
        pathAndQuery: `/api/v1/devices/${TOKEN}`,
        requestBody: '{"os":"x"}',
        responseBody: '{"ok":true}',
      })
      assert.equal(reason(request(plane, presenting, [put])), UNFIT)
    })

    it('FP: a percent- or JSON-encoded spelling never hides the issued token', () => {
      // `key`: a field name too short to be id-grade itself, so only the token can match.
      const responseBody = JSON.stringify({ key: `+${TOKEN}` })
      const escaped = `{"key":"+\\u0039${TOKEN.slice(1)}"}`
      for (const probe of [
        { requestHeaders: FORM, requestBody: `key=%2B${TOKEN}&file=PK` },
        { requestHeaders: JSON_CT, requestBody: escaped },
      ]) {
        const over = { ...presenting, probe }
        assert.equal(reason(request(plane, over, [enrol()])), UNFIT, probe.requestBody)
        assert.equal(reason(request(plane, over, [enrol({ responseBody })])), UNFIT)
        const other = enrol({ responseBody: '{"ok":true}' })
        assert.equal(reason(request(plane, over, [other])), 'confirmed', probe.requestBody)
      }
    })

    it('TP twin: another open write under the same parent resource registers nothing', () => {
      const pathAndQuery = `/api/v1/spaces/${TOKEN}/uploads`
      const over = {
        authControl: { pathAndQuery },
        negControl: { pathAndQuery },
        probe: { pathAndQuery },
        guard: { pathAndQuery: `/api/v1/spaces/${TOKEN}/folders` },
        guardServed: { pathAndQuery: `/api/v1/spaces/${TOKEN}/folders` },
      }
      const comment = enrol({
        pathAndQuery: `/api/v1/spaces/${TOKEN}/comments`,
        responseBody: `{"space":"${TOKEN}"}`,
      })
      assert.equal(reason(request(plane, over, [comment])), 'confirmed')
    })

    it('TP twin: an earlier try of the same signed-out create issues nothing, whatever id it named', () => {
      const requestBody = `folder=${TOKEN}&file=PK`
      const upload = { requestHeaders: FORM, requestBody }
      const over = { probe: upload, authControl: upload }
      const tried = enrol({
        ...upload,
        pathAndQuery: UPLOADS,
        responseBody: `{"folder":"${TOKEN}"}`,
      })
      assert.equal(reason(request(plane, over, [tried])), 'confirmed')
    })

    it('TP twin: a refused create or a safe read that named the id itself hands out nothing', () => {
      const requestBody = JSON.stringify({ folder: TOKEN })
      const refusedTry = enrol({ requestBody, ...refusal, responseBody: requestBody })
      const read = enrol({
        exchangeId: 'read',
        at: 30,
        method: 'GET',
        pathAndQuery: `/api/v1/folders/${TOKEN}`,
        requestBody: null,
        status: 200,
        responseBody: requestBody,
      })
      assert.equal(reason(request(plane, presenting, [refusedTry, read])), 'confirmed')
    })

    it('TP twin: an enrolment token the create never presents still confirms', () => {
      const noFormToken = { ...presenting, probe: presenting.authControl }
      assert.equal(reason(request(plane, noFormToken, [enrol()])), 'confirmed')
    })

    it('TP twin: refusals that echo the id of the route they were sent to hand out nothing', () => {
      const pathAndQuery = `/api/v1/spaces/${TOKEN}/uploads`
      const echo = { pathAndQuery, responseBody: JSON.stringify({ path: pathAndQuery }) }
      const over = {
        authControl: { pathAndQuery },
        negControl: echo,
        probe: { pathAndQuery },
        guard: { pathAndQuery: `/api/v1/spaces/${TOKEN}/folders` },
        guardServed: { pathAndQuery: `/api/v1/spaces/${TOKEN}/folders` },
      }
      assert.equal(reason(request(plane, over)), 'confirmed')
    })

    it('Family CD: every variant applies to the confirming round and rejects', () => {
      const subject: FuzzSubject = {
        kind: 'kis',
        snapshot: { claims: {}, causal: request(plane) },
      }
      assert.deepEqual(evaluateCausalCapsule(subject), { confirmed: true, rejectedBy: null })
      const family = CLEAN_TWIN_MUTATORS.filter(m => Object.hasOwn(R305_CD_VARIANTS, m.name))
      const report = fuzzCleanTwins(
        [{ fixture: `row-insert-${plane}`, subject }],
        evaluateCausalCapsule,
        family,
      )
      assert.equal(report.appliedCount, Object.values(R305_CD_VARIANTS).flat().length)
      assert.deepEqual(report.counterexamples, [])
    })
  })
