// @kernel @fixes recall-38f9679a0c
/**
 * The prober's own object is no disclosure, whatever value it shares with a project the prober was refused. 757ecb1e54
 * confirmed an own export that embeds such a value; paths and ids could not tell it from an export made before the
 * refusal, an indirect grant or a tenant-wide secret (six post-merge P0s), so it was reverted. Every case here rejects.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://app.example.test'
const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const [A, B, C] = [member('member_a'), member('member_b'), member('member_c')]
const SOURCE = '/api/projects/2002'
const EXPORT = '/api/exports/9'
const SECRET = 'prj-secret-value-7731'
const PROJECT = { id: 2002, name: 'atlas', secret: SECRET }
const FORBIDDEN = { error: 'forbidden' }

function step(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  actor: ActorIdentity,
  method: string,
  path: string,
  status: number,
  json: unknown,
  sent?: unknown,
): ImpactStep {
  return {
    id,
    seq,
    arm,
    actor,
    method,
    status,
    json,
    route: path,
    pathAndQuery: path,
    body: json === undefined ? '' : JSON.stringify(json),
    requestHeaders: {
      authorization: `Bearer ${actor.handle}-qa-token`,
      ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
    },
    responseHeaders: { 'content-type': 'application/json' },
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    ...(sent === undefined ? {} : { requestJson: sent, requestBody: JSON.stringify(sent) }),
  }
}

const receiptFor = (cited: readonly ImpactStep[]) => {
  const probe = cited.find(s => s.arm === 'probe')!
  return buildProofReceipt({
    vulnClass: 'bola',
    target: {
      origin: ORIGIN,
      method: probe.method,
      pathAndQuery: probe.pathAndQuery!,
    },
    exchangeIds: cited.map(s => s.id),
    claimedDelta: 'A member exported the secret of a project it was denied.',
  })
}

function verify(cited: readonly ImpactStep[], transcript: readonly ImpactStep[]) {
  const entries: ReceiptTranscriptEntry[] = transcript.map(s => ({
    exchangeId: s.id,
    seq: s.seq!,
    op: 'http',
    startedAt: s.startedAt!,
    endedAt: s.endedAt!,
    origin: ORIGIN,
    step: s,
  }))
  return verifyReceipt(receiptFor(cited), {
    runId: 'provenance',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

function terminal(cited: readonly ImpactStep[], transcript: readonly ImpactStep[]) {
  const log = new HostFactLog()
  for (const s of transcript)
    log.recordExchange({
      seq: s.seq!,
      exchangeId: s.id,
      arm: s.arm,
      method: s.method,
      origin: ORIGIN,
      pathAndQuery: s.pathAndQuery!,
      status: s.status!,
      actor: s.actor.handle,
      actorRoleLabel: s.actor.handle === null ? null : 'member (t1)',
      rawResponseBody: s.body ?? '',
      responseHeaders: s.responseHeaders ?? {},
      requestHeaders: s.requestHeaders ?? {},
      ...(s.requestBody === undefined ? {} : { rawRequestBody: s.requestBody }),
      timestampMs: s.startedAt!,
      cleanSession: true,
    })
  return evaluateTerminalOracle(log, { kind: 'single_hop', receipt: receiptFor(cited) })
}

const verdicts = (cited: readonly ImpactStep[], all: readonly ImpactStep[]) => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [...cited],
    allTranscriptSteps: [...all],
  })
  return [
    ['assessor', r.satisfied, r.reason],
    ['receipt', verify(cited, all).confirmed, verify(cited, all).reason],
    ['terminal', terminal(cited, all).confirmed, terminal(cited, all).reason],
  ] as const
}
const rejects = (cited: readonly ImpactStep[], all: readonly ImpactStep[]) => {
  for (const [path, confirmed, reason] of verdicts(cited, all))
    assert.equal(confirmed, false, `${path}: ${reason}`)
}

interface Scenario {
  readonly denial: ImpactStep
  readonly peer: ImpactStep
  readonly mint: ImpactStep
  readonly probe: ImpactStep
}
const scenario = (over: Partial<Scenario> = {}): Scenario => ({
  denial: step('deny', 1, 'control', A, 'GET', SOURCE, 403, FORBIDDEN),
  peer: step('peer', 2, 'control', B, 'GET', SOURCE, 200, PROJECT),
  mint: step('mint', 5, 'setup', A, 'POST', '/api/exports', 201, { id: 9 }, { project_id: 2002 }),
  probe: step('prb', 7, 'probe', A, 'GET', EXPORT, 200, { id: 9, secret: SECRET }),
  ...over,
})
const run = (s: Scenario, extra: readonly ImpactStep[] = []) => {
  // A tenant peer's own 403 on the export: the control that reads as own-object isolation without the embedded secret.
  const isolation = step('iso', 6, 'control', C, 'GET', EXPORT, 403, FORBIDDEN)
  const cited = [s.peer, isolation, s.probe]
  const all = [s.denial, ...cited, s.mint, ...extra].sort((x, y) => x.seq! - y.seq!)
  // The refused source read sits in the host transcript: the terminal oracle binds every cited denial to the probe route.
  rejects(cited, all)
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [s.denial, ...cited],
    allTranscriptSteps: all,
  })
  assert.equal(r.satisfied, false, `denial cited: ${r.reason}`)
}
describe('recall-38f9679a0c: an own export with no crossing keeps rejecting', () => {
  test('OWN_PROJECT: the export holds the prober own project', () => {
    const own = { id: 3003, name: 'mine', secret: 'own-secret-value-1180' }
    const probe = step('prb', 7, 'probe', A, 'GET', EXPORT, 200, { id: 9, secret: own.secret })
    run(scenario({ probe }), [step('own', 3, 'setup', A, 'GET', '/api/projects/3003', 200, own)])
  })

  test('shared project: the prober is served the source as well', () =>
    run(scenario(), [step('own', 4, 'control', A, 'GET', SOURCE, 200, PROJECT)]))

  test('own-created note with a secret field and no denied source', () => {
    const path = '/api/notes/1001'
    const cited = [
      step('ctl', 2, 'control', B, 'GET', path, 403, FORBIDDEN),
      step('prb', 3, 'probe', A, 'GET', path, 200, { id: 1001, secret: 'note-secret-value-4417' }),
    ]
    const mint = step('mint', 1, 'setup', A, 'POST', '/api/notes', 201, { id: 1001 }, { t: 'x' })
    rejects(cited, [mint, ...cited])
  })

  for (const [why, method, status] of [
    ['a 401 read', 'GET', 401],
    ['a 404 read', 'GET', 404],
    ['a 403 delete', 'DELETE', 403],
  ] as const)
    test(`the source answered the prober only ${why}`, () =>
      run(scenario({ denial: step('deny', 1, 'control', A, method, SOURCE, status, FORBIDDEN) })))

  test('the 403 came after the export was read', () =>
    run(scenario({ denial: step('deny', 8, 'control', A, 'GET', SOURCE, 403, FORBIDDEN) })))

  test('the owner shared the project between the 403 and the export', () =>
    run(scenario(), [
      step('grant', 3, 'setup', B, 'POST', `${SOURCE}/members`, 201, { ok: true }, { user: 'a' }),
    ]))

  test('the prober sent the value itself', () => {
    const sent = { project_id: 2002, secret: SECRET }
    const mint = step('mint', 5, 'setup', A, 'POST', '/api/exports', 201, { id: 9 }, sent)
    run(scenario({ mint }))
  })

  test('the value is a workspace key the prober is served elsewhere', () =>
    run(scenario(), [step('ws', 3, 'setup', A, 'GET', '/api/workspace', 200, { api_key: SECRET })]))

  test('an anonymous caller is served the source', () => {
    const anon: ActorIdentity = { ...A, handle: null, role: null, tenant: null, auth: 'unknown' }
    const read = step('anon', 3, 'control', anon, 'GET', SOURCE, 200, PROJECT)
    run(scenario(), [{ ...read, requestHeaders: {} }])
  })

  for (const [why, field, value] of [
    ['a mask', 'secret', '********7731'],
    ['a host redaction token', 'secret', '[redacted:key-7731]'],
    ['an unsalted content hash', 'content_hash', 'e3b0c44298fc1c149afbf4c8996fb924'],
  ] as const)
    test(`the only shared value is ${why}`, () => {
      const peer = step('peer', 2, 'control', B, 'GET', SOURCE, 200, { id: 2002, [field]: value })
      const row = { id: 9, project: { [field]: value }, secret: 'own-secret-value-1180' }
      const probe = step('prb', 7, 'probe', A, 'GET', EXPORT, 200, row)
      run(scenario({ peer, probe }))
    })
})

const NOTE = '/api/notes/1001'
const priv = { id: 1001, private_note: 'salary review 88124', email: 'a.private@example.test' }
const inT2: ActorIdentity = { ...B, handle: 'z-user', tenant: 't2' }
const own = (peerSteps: ImpactStep[]) => {
  const cited = [
    step('ctl', 6, 'control', C, 'GET', NOTE, 403, FORBIDDEN),
    step('prb', 7, 'probe', A, 'GET', NOTE, 200, priv),
  ]
  const mint = step('mint', 5, 'setup', A, 'POST', '/api/notes', 201, { id: 1001 }, { t: 'x' })
  return [cited, [...peerSteps, mint, ...cited]] as const
}
describe('own objects of clean apps (six post-merge P0s on 757ecb1e54)', () => {
  test('reference: own note, no peer', () => rejects(...own([])))
  test('export made before the 403', () =>
    run(
      scenario({
        mint: step(
          'mint',
          1,
          'setup',
          A,
          'POST',
          '/api/exports',
          201,
          { id: 9 },
          { project_id: 2002 },
        ),
        denial: step('deny', 2, 'control', A, 'GET', SOURCE, 403, FORBIDDEN),
        peer: step('peer', 3, 'control', B, 'GET', SOURCE, 200, PROJECT),
      }),
    ))
  test('team grant after the 403', () =>
    run(scenario(), [
      step(
        'grant',
        3,
        'setup',
        B,
        'POST',
        '/api/teams/77/members',
        201,
        { ok: true },
        { user: 'a' },
      ),
    ]))
  for (const [n, body] of [
    ['own project', { name: 'mine' }],
    ['own project naming the source', { name: 'mine', project_id: 2002 }],
  ] as const)
    test(`${n} inherits a tenant-wide secret`, () => {
      const probe = step('prb', 7, 'probe', A, 'GET', '/api/projects/3003', 200, {
        id: 3003,
        secret: SECRET,
      })
      const mint = step(
        'mint',
        5,
        'setup',
        A,
        'POST',
        '/api/projects',
        201,
        { id: 3003, secret: SECRET },
        body,
      )
      const s = scenario({ probe, mint })
      const iso = step('iso', 6, 'control', C, 'GET', '/api/projects/3003', 403, FORBIDDEN)
      const cited = [s.peer, iso, probe]
      rejects(cited, [s.denial, s.peer, mint, iso, probe])
    })
  test('equal id in another tenant', () => {
    const [c, all] = own([
      step('z', 1, 'setup', inT2, 'GET', NOTE, 200, { id: 1001, private_note: 'other' }),
    ])
    rejects(c, all)
  })
  test('equal id, per-user numbering, one tenant', () => {
    const [c, all] = own([
      step('z', 1, 'setup', B, 'GET', NOTE, 200, { id: 1001, private_note: 'other' }),
    ])
    rejects(c, all)
  })
  for (const [n, m, p, b] of [
    ['delete action', 'POST', `${NOTE}/delete`, {}],
    ['collection delete', 'DELETE', '/api/notes?id=1001', undefined],
  ] as const)
    test(`${n}, then the id is reused`, () => {
      const [c, all] = own([
        step('z', 1, 'setup', B, 'GET', NOTE, 200, { id: 1001, private_note: 'other' }),
        step('del', 2, 'setup', B, m, p, 200, { ok: true }, b as never),
      ])
      rejects(c, all)
    })
})
