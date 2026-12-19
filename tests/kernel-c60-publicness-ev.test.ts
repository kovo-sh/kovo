/**
 * @kernel C60-1FILE-PUBLICNESS: `proof-kernel/publicness.ts` reads request bodies only as wire custody
 * (`stepRequestBody` text first, a record only when lossless, decoded by the view's own `decodeRawWireJson`). A body with
 * no single wire reading (a repeated JSON key, BH67; a record that lost wire identity past 2^53) never lifts a veto:
 *   - an unread probe body leaves its operation's publicness unproven (`assessPublicness` / the stage fail closed);
 *   - an unread denied-control body binds no differential baseline and masks every body differential;
 *   - a lost witness body keeps its same-route veto; a lost probe body echoes every value (binds no victim record).
 * Each rejecting case is accepted on the pre-migration kernel; each has a lossless clean twin that keeps its verdict.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, type OracleSpec } from '../src/server/oracle-spec.ts'
import {
  assessPublicness,
  crossTenantReadBindsVictimRecord,
  evaluateMustBeNonPublicStage,
  probeDifferentialValues,
  stepServesRecord,
} from '../src/server/proof-kernel/publicness.ts'

const specOf = (id: string): OracleSpec => {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(id)
  assert.ok(spec, `${id} registered`)
  return spec
}

const ORIGIN = 'http://127.0.0.1:4420'
const GQL = '/graphql'
const UNSAFE_ID = 9007199254740993 // past 2^53: the record re-serializes to another object's bytes
const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
const member = (handle: string, tenant: string) =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as const

function step(over: Partial<ImpactStep> & { id: string }): ImpactStep {
  return {
    arm: 'setup',
    method: 'POST',
    route: GQL,
    pathAndQuery: GQL,
    status: 200,
    actor: anon,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    ...over,
  }
}

const CATALOG_DOC = '{ catalog { id title } }'
const ACCOUNT_DOC = '{ account { id email } }'
const anonCatalog = step({
  id: 'anon_catalog',
  arm: 'control',
  requestJson: { query: CATALOG_DOC },
  json: { data: { catalog: [{ id: 'c-1', title: 'Public item' }] } },
})
const probeOver = (over: Partial<ImpactStep>): ImpactStep =>
  step({
    id: 'prb',
    arm: 'probe',
    actor: member('member_b', 'tenant-b'),
    json: { data: { account: { id: 'acct-7', email: 'member-a@example.test' } } },
    ...over,
  })

describe('C60 publicness: an unread probe body never lifts the publicness veto', () => {
  // The raw body repeats `query`: a first-wins server runs the public catalog read the anonymous control was served,
  // while the record's last-wins fold names the private account read the witness does not overlap.
  const repeated = probeOver({
    requestBody: `{"query":${JSON.stringify(CATALOG_DOC)},"query":${JSON.stringify(ACCOUNT_DOC)}}`,
    requestJson: { query: ACCOUNT_DOC },
  })
  const lossless = probeOver({ requestJson: { query: ACCOUNT_DOC } })
  const lossy = probeOver({ requestJson: { query: ACCOUNT_DOC, variables: { id: UNSAFE_ID } } })

  test('a repeated-key probe body is publicness-unproven (assessPublicness and the stage fail closed)', () => {
    const verdict = assessPublicness({ steps: [anonCatalog, repeated], probe: repeated })
    assert.equal(verdict.public, true)
    assert.ok(verdict.reason.includes('repeated JSON key'), verdict.reason)
    const stage = evaluateMustBeNonPublicStage({
      spec: specOf('impact:authorization'),
      steps: [anonCatalog, repeated],
      probe: repeated,
    })
    assert.equal(stage.passed, false, stage.reason)
    assert.ok(stage.reason.includes('no single wire reading'), stage.reason)
  })

  test('a lossy-record probe body is publicness-unproven on the bypass path too', () => {
    const verdict = assessPublicness({ steps: [anonCatalog, lossy], probe: lossy })
    assert.equal(verdict.public, true)
    assert.ok(verdict.reason.includes('lost wire identity'), verdict.reason)
    const stage = evaluateMustBeNonPublicStage({
      spec: specOf('auth_bypass'),
      steps: [anonCatalog, lossy],
      probe: lossy,
    })
    assert.equal(stage.passed, false, stage.reason)
  })

  test('clean twin: the lossless private read stays non-public (no overlapping anonymous witness)', () => {
    assert.equal(
      assessPublicness({ steps: [anonCatalog, lossless], probe: lossless }).public,
      false,
    )
    const stage = evaluateMustBeNonPublicStage({
      spec: specOf('impact:authorization'),
      steps: [anonCatalog, lossless],
      probe: lossless,
    })
    assert.equal(stage.passed, true, stage.reason)
  })

  test('lossless wire decoding: raw text and its lossless record decode to one operation', () => {
    const rawCatalog = probeOver({
      requestBody: JSON.stringify({ query: CATALOG_DOC }),
      json: { data: { catalog: [{ id: 'c-1', title: 'Public item' }] } },
    })
    const recordCatalog = probeOver({
      requestJson: { query: CATALOG_DOC },
      json: rawCatalog.json,
    })
    for (const probe of [rawCatalog, recordCatalog]) {
      const verdict = assessPublicness({ steps: [anonCatalog, probe], probe })
      assert.equal(verdict.public, true, verdict.reason)
      assert.equal(verdict.referenceId, 'anon_catalog')
    }
  })
})

describe('C60 publicness: a lost witness body keeps its veto', () => {
  const probe = probeOver({
    requestJson: { query: CATALOG_DOC },
    json: { data: { catalog: [{ id: 'c-1', title: 'Public item' }] } },
  })
  const lostWitness = (route: string): ImpactStep =>
    step({
      ...anonCatalog,
      route,
      pathAndQuery: route,
      requestJson: { query: CATALOG_DOC, variables: { cursor: UNSAFE_ID } },
    })

  test('an anonymous same-route read whose record lost wire identity still proves the surface public', () => {
    const verdict = assessPublicness({ steps: [lostWitness(GQL), probe], probe })
    assert.equal(verdict.public, true, verdict.reason)
    assert.equal(verdict.referenceId, 'anon_catalog')
  })

  test('clean twin: a lost witness on another route vetoes nothing', () => {
    const verdict = assessPublicness({ steps: [lostWitness('/graphql-admin'), probe], probe })
    assert.equal(verdict.public, false, verdict.reason)
  })
})

describe('R3-05: a witness whose codec operation depends on text vs record keeps its veto', () => {
  // The witness and the private probe name the same GraphQL operation; only the witness's wire framing differs.
  const accountData = { data: { account: { id: 'acct-7', email: 'member-a@example.test' } } }
  const probe = probeOver({ requestJson: { query: ACCOUNT_DOC }, json: accountData })
  const witness = (over: Partial<ImpactStep>): ImpactStep =>
    step({ id: 'anon_account', arm: 'control', json: accountData, ...over })
  const padded = witness({
    requestJson: { query: ACCOUNT_DOC, extensions: { trace: 'x'.repeat(300_000) } },
  })
  const relabeled = witness({
    requestHeaders: { 'content-type': 'application/graphql' },
    requestJson: { query: ACCOUNT_DOC },
  })
  const stage = (w: ImpactStep) =>
    evaluateMustBeNonPublicStage({
      spec: specOf('impact:authorization'),
      steps: [w, probe],
      probe,
    })

  for (const [name, w] of [
    ['a JSON body past the codec parse bound', padded],
    ['a JSON envelope under a raw-document content type', relabeled],
  ] as const) {
    test(`${name}: the anonymous same-operation witness still proves the surface public`, () => {
      const verdict = assessPublicness({ steps: [w, probe], probe })
      assert.equal(verdict.public, true, verdict.reason)
      assert.equal(verdict.referenceId, 'anon_account')
      assert.equal(stage(w).passed, false)
    })
  }

  test('clean twin: a plain witness of another operation vetoes nothing', () => {
    const other = witness({
      requestJson: { query: CATALOG_DOC },
      json: { data: { catalog: [{ id: 'c-1', title: 'Public item' }] } },
    })
    assert.equal(assessPublicness({ steps: [other, probe], probe }).public, false)
    assert.equal(stage(other).passed, true)
  })
})

describe('C60 publicness: an unread denied-control body binds no differential baseline', () => {
  const ROUTE = '/api/reports/export'
  const rest = (over: Partial<ImpactStep> & { id: string }): ImpactStep =>
    step({ route: ROUTE, pathAndQuery: ROUTE, json: { rows: [{ id: 'r-1', total: 14 }] }, ...over })
  const probe = rest({ id: 'prb', arm: 'probe', requestJson: { mode: 'elevated', view: 'full' } })
  const witness = rest({ id: 'sib', requestJson: { mode: 'elevated' } })
  const denied = (id: string, body: Partial<ImpactStep>): ImpactStep =>
    rest({ id, arm: 'control', status: 401, json: { error: 'authentication_required' }, ...body })
  const repeatedControl = denied('ctl_rep', {
    requestBody: '{"view":"full","view":"basic"}',
    requestJson: { view: 'basic' },
  })
  const stage = (steps: readonly ImpactStep[]) =>
    evaluateMustBeNonPublicStage({ spec: specOf('auth_bypass'), steps, probe })

  test('the only denied control repeats a JSON key: nothing is differential, the re-carrying witness is public', () => {
    const res = stage([repeatedControl, probe, witness])
    assert.equal(res.public, true, res.reason)
    assert.equal(res.passed, false)
  })

  test('an unread denied control beside a bound one masks every body differential', () => {
    const readable = denied('ctl_ok', { requestJson: { view: 'full' } })
    const res = stage([readable, repeatedControl, probe, witness])
    assert.equal(res.public, true, res.reason)
    const values = probeDifferentialValues(
      { ...probe, requestHeaders: { 'x-client-build': '7' } },
      [readable, repeatedControl],
    )
    assert.deepEqual([...values], ['h\u0000x-client-build\u00007'])
  })

  test('clean twin: a lossless denied control keeps the body differential (the re-carrying witness is excluded)', () => {
    const res = stage([denied('ctl_ok', { requestJson: { view: 'basic' } }), probe, witness])
    assert.equal(res.public, false, res.reason)
    assert.equal(res.passed, true, res.reason)
  })

  test('lossless wire decoding: a raw JSON body reads the same fields as its record', () => {
    const control = denied('ctl_ok', { requestJson: { view: 'full' } })
    const raw = rest({ id: 'prb_raw', requestBody: '{"mode":"elevated","view":"full"}' })
    const fromRaw = [...probeDifferentialValues(raw, [control])]
    assert.deepEqual(fromRaw, [...probeDifferentialValues(probe, [control])])
    assert.deepEqual(fromRaw, ['f\u0000mode\u0000"elevated"'])
  })
})

describe('C60 publicness: a lost probe body binds no victim record', () => {
  const ROUTE = '/api/notes/n-1'
  const NOTE = { note: { id: 'n-1', text: 'quarterly vendor shortlist draft' } }
  const victim = step({
    id: 'victim_read',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    actor: member('member_a', 'tenant-a'),
    requestHeaders: null,
    json: NOTE,
  })
  const probeWith = (over: Partial<ImpactStep>): ImpactStep =>
    step({
      id: 'prb',
      arm: 'probe',
      method: 'GET',
      route: ROUTE,
      pathAndQuery: ROUTE,
      actor: member('member_b', 'tenant-b'),
      json: NOTE,
      ...over,
    })

  test('a probe whose request record lost wire identity serves and binds nothing (fail closed)', () => {
    const probe = probeWith({ requestJson: { cursor: UNSAFE_ID } })
    assert.equal(stepServesRecord(probe), false)
    const bind = crossTenantReadBindsVictimRecord(probe, {
      steps: [victim, probe],
      objectScoped: true,
    })
    assert.equal(bind.bound, false, bind.reason)
  })

  test('clean twin: the lossless probe binds the victim-only note content', () => {
    const probe = probeWith({ requestJson: { cursor: 42 } })
    assert.equal(stepServesRecord(probe), true)
    const bind = crossTenantReadBindsVictimRecord(probe, {
      steps: [victim, probe],
      objectScoped: true,
    })
    assert.equal(bind.bound, true, bind.reason)
  })
})

describe('C60 publicness: corpus pin shape', () => {
  test('the rejecting corpus pin is an FP case whose second denied control record lost wire identity', () => {
    const id = 'r305-c60-publicness-ev-lossy-control-fp'
    const read = (p: string) => JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8'))
    const pin = read(`./parity/corpus/${id}.json`)
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.covers.files.includes('src/server/proof-kernel/publicness.ts'))
    assert.equal(read(`./parity/pin-signatures/${id}.json`).id, id)
  })
})
