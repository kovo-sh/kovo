// @kernel @fixes recall-38f9679a0c
/**
 * The prober's own export that embeds a peer's secret from a project the prober was refused is a disclosure, although the
 * prober created the export. Its own data, data it was served or sent itself, and a source with no 403 read keep rejecting.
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

const receiptFor = (cited: ImpactStep[]) => {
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

function verify(cited: ImpactStep[], transcript: ImpactStep[]) {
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

function terminal(cited: ImpactStep[], transcript: ImpactStep[]) {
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

const verdicts = (cited: ImpactStep[], all: ImpactStep[]) => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: cited,
    allTranscriptSteps: all,
  })
  return [
    ['assessor', r.satisfied, r.reason],
    ['receipt', verify(cited, all).confirmed, verify(cited, all).reason],
    ['terminal', terminal(cited, all).confirmed, terminal(cited, all).reason],
  ] as const
}
const confirms = (cited: ImpactStep[], all: ImpactStep[]) => {
  for (const [path, confirmed, reason] of verdicts(cited, all))
    assert.equal(confirmed, true, `${path}: ${reason}`)
}
const rejects = (cited: ImpactStep[], all: ImpactStep[]) => {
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
const run = (
  check: (cited: ImpactStep[], all: ImpactStep[]) => void,
  s: Scenario,
  extra: readonly ImpactStep[] = [],
) => {
  // A tenant peer's own 403 on the export: the control that reads as own-object isolation without the embedded secret.
  const isolation = step('iso', 6, 'control', C, 'GET', EXPORT, 403, FORBIDDEN)
  const cited = [s.peer, isolation, s.probe]
  const all = [s.denial, ...cited, s.mint, ...extra].sort((x, y) => x.seq! - y.seq!)
  // The refused source read sits in the host transcript: the terminal oracle binds every cited denial to the probe route.
  check(cited, all)
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [s.denial, ...cited],
    allTranscriptSteps: all,
  })
  assert.equal(r.satisfied, check === confirms, `denial cited: ${r.reason}`)
}
const digest = { sha256Prefix: 'ab12cd34ef56', kind: 'named_secret', fieldPath: 'body.secret' }
const redacted = (s: ImpactStep): ImpactStep => {
  const json = { ...(s.json as object), secret: '[redacted]' }
  return { ...s, json, body: JSON.stringify(json), structuredSecretMatches: [digest] }
}

describe('recall-38f9679a0c: an own export embedding a denied peer secret confirms', () => {
  test('verbatim secret', () => run(confirms, scenario()))

  // With the denial cited, the receipt's anon-control guard (`proof-receipt-8.ts`) still asks for a denied peer here.
  test('assessor: no peer ever asked for the export', () => {
    const s = scenario()
    const cited = [s.denial, s.peer, s.probe]
    const r = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: cited,
      allTranscriptSteps: [s.denial, s.peer, s.mint, s.probe],
    })
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence.boundaryControlDenied, false)
  })

  test('verbatim secret nested in the export', () => {
    const probe = step('prb', 7, 'probe', A, 'GET', EXPORT, 200, { id: 9, project: PROJECT })
    run(confirms, scenario({ probe }))
  })

  test('another member of the project reads it too', () =>
    run(confirms, scenario(), [step('c', 3, 'control', C, 'GET', SOURCE, 200, PROJECT)]))

  test('the creation response already carried the secret', () => {
    const mint = step(
      'mint',
      5,
      'setup',
      A,
      'POST',
      '/api/exports',
      201,
      { id: 9, secret: SECRET },
      { project_id: 2002 },
    )
    run(confirms, scenario({ mint }))
  })

  test('matched victim fingerprint over redacted bodies', () => {
    const s = scenario()
    const cited = [s.denial, redacted(s.peer), redacted(s.probe)]
    const r = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: cited,
      allTranscriptSteps: [...cited, s.mint],
    })
    assert.equal(r.satisfied, true, r.reason)
    assert.match(r.reason, /^Victim-held credential/)
  })
})

describe('recall-38f9679a0c: an own export with no crossing keeps rejecting', () => {
  test('OWN_PROJECT: the export holds the prober own project', () => {
    const own = { id: 3003, name: 'mine', secret: 'own-secret-value-1180' }
    const probe = step('prb', 7, 'probe', A, 'GET', EXPORT, 200, { id: 9, secret: own.secret })
    run(rejects, scenario({ probe }), [
      step('own', 3, 'setup', A, 'GET', '/api/projects/3003', 200, own),
    ])
  })

  test('shared project: the prober is served the source as well', () =>
    run(rejects, scenario(), [step('own', 4, 'control', A, 'GET', SOURCE, 200, PROJECT)]))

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
      run(
        rejects,
        scenario({ denial: step('deny', 1, 'control', A, method, SOURCE, status, FORBIDDEN) }),
      ))

  test('the 403 came after the export was read', () =>
    run(
      rejects,
      scenario({ denial: step('deny', 8, 'control', A, 'GET', SOURCE, 403, FORBIDDEN) }),
    ))

  test('the owner shared the project between the 403 and the export', () =>
    run(rejects, scenario(), [
      step('grant', 3, 'setup', B, 'POST', `${SOURCE}/members`, 201, { ok: true }, { user: 'a' }),
    ]))

  test('the prober sent the value itself', () => {
    const sent = { project_id: 2002, secret: SECRET }
    const mint = step('mint', 5, 'setup', A, 'POST', '/api/exports', 201, { id: 9 }, sent)
    run(rejects, scenario({ mint }))
  })

  test('the value is a workspace key the prober is served elsewhere', () =>
    run(rejects, scenario(), [
      step('ws', 3, 'setup', A, 'GET', '/api/workspace', 200, { api_key: SECRET }),
    ]))

  test('an anonymous caller is served the source', () => {
    const anon: ActorIdentity = { ...A, handle: null, role: null, tenant: null, auth: 'unknown' }
    const read = step('anon', 3, 'control', anon, 'GET', SOURCE, 200, PROJECT)
    run(rejects, scenario(), [{ ...read, requestHeaders: {} }])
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
      run(rejects, scenario({ peer, probe }))
    })
})
