/**
 * @kernel
 * DJ-3 Wave 0 (`dj3-s3-kernel-terminal-action-binding`, <5s, `$0`): paired TP / clean-twin specs of the kernel's REST
 * action binding (`rest-action-binding.ts`) and the `P_term` terminal command calibration plus HTML calibrated subset
 * (`terminal-command-calibration.ts`), replayed through the real kernel facade (`createKernel().evaluateCausalProof`)
 * over synthetic app-a record ledgers. A same-tenant viewer acts on the owner's pending record `rc-1` while an
 * outranking admin, a third tenant and an anonymous replay are all denied the identical request.
 *  - TP-1: a bodyless one-way query command `POST /api/records/rc-1?command=approve` flips `status.id`,
 *    `pendingApproval` and `approvedOn` on `GET /api/records/rc-1`; the owner calibrated it on `rc-9` (`cmd1` served,
 *    `cmd2` a `409` state refusal) beside the untouched sibling control `C0` (`rc-5`, still pending);
 *  - TP-2: a single action segment `PUT /api/records/rc-1/pricing {"price":12}` moves `price` and the derived `total`;
 *  - Trap-1 (0 FP): a counter field, an auth-refused / not-found / malformed `cmd2`, `C0` drifting with the
 *    calibration, a `409` `cmd2` whose entity moved on, an uncited `C0`, a volatile-only change;
 *  - Trap-2 (0 FP): the clean twin denies the viewer (`403`), another record's command, a nested child route, a
 *    percent-encoded dot segment.
 * `tests/parity/corpus/r305-dj3-terminal-action-binding-fp.json` pins the exact sealed requests of every round.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  calibratedSubmitterSubsetMiss,
  judgeTerminalCommandCalibration,
  positionKey,
} from '../src/server/kernel/causal/terminal-command-calibration.ts'
import type { CodecDocument, CodecPath } from '../src/server/kernel/causal/entity-binding.ts'

const ORIGIN = 'https://app-a.example.test'
const RECORDS = '/api/records'
const FORBIDDEN = JSON.stringify({ error: 'forbidden' })

type Rec = Readonly<Record<string, unknown>>
const pending = (id: string): Rec => ({
  id,
  title: id === 'rc-1' ? 'quarterly' : 'calibration',
  status: { id: 100 },
  pendingApproval: true,
  approvedOn: null,
  approvals: 0,
  price: 10,
  quantity: 2,
  total: 20,
})
const approved = (id: string): Rec => ({
  ...pending(id),
  status: { id: 200 },
  pendingApproval: false,
  approvedOn: '2026-12-01',
  approvals: 1,
})

interface Step {
  readonly id: string
  readonly who: string
  readonly method: 'GET' | 'POST' | 'PUT'
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: string
}

function ledgerOf(steps: readonly Step[]): RawFactExchangeInput[] {
  return steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    method: s.method,
    pathAndQuery: s.path,
    actorPersona: s.who,
    status: s.status,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
    },
    ...(s.body === undefined ? {} : { requestBody: s.body }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: s.response,
    sentOrder: null,
    doneOrder: null,
    wireAuthCustody: { kind: 'unprojected', reason: 'fact_log_unbound' },
  }))
}

const read = (id: string, who: string, rec: string, doc: Rec | null, status = 200): Step => ({
  id,
  who,
  method: 'GET',
  path: `${RECORDS}/${rec}`,
  status,
  response: doc === null ? FORBIDDEN : JSON.stringify(doc),
})
const created = (id: string, rec: string): Step => ({
  id,
  who: 'owner',
  method: 'POST',
  path: RECORDS,
  status: 201,
  body: JSON.stringify({ title: rec === 'rc-1' ? 'quarterly' : 'calibration' }),
  response: JSON.stringify(pending(rec)),
})

/** One round's deviations from the confirming TP. */
interface Round {
  /** `command`: TP-1's owner-calibrated query command; `pricing`: TP-2's single action segment. */
  readonly kind: 'command' | 'pricing'
  /** The probe's request target (`{id}`: the victim's handle; default: the round kind's own route). */
  readonly probePath?: string
  /** The probe's wire status (default `200`); a refused probe answers `{"error":"forbidden"}`. */
  readonly probeStatus?: number
  /** The owner's `cmd2` wire status (default `409`) and the calibration record after it (default: as after `cmd1`). */
  readonly cmd2?: number
  readonly after2?: Rec
  /** `C0`'s read after `cmd2` (default: still pending); `null` cites no `C0` at all. */
  readonly controlAfter?: Rec | null
  /** The victim's read after the probe (default: approved / repriced). */
  readonly after?: Rec
  /** The target field (default `pendingApproval`, boolean). */
  readonly field?: 'pendingApproval' | 'approvals'
}

const PATHS = {
  command: (rec: string) => `${RECORDS}/${rec}?command=approve`,
  pricing: (rec: string) => `${RECORDS}/${rec}/pricing`,
} as const
const PRICING_BODY = JSON.stringify({ price: 12 })
const repriced = (id: string): Rec => ({ ...pending(id), price: 12, total: 24 })

function stepsOf(r: Round): Step[] {
  const command = r.kind === 'command'
  const probePath = (r.probePath ?? PATHS[r.kind]('{id}')).replace('{id}', 'rc-1')
  const body = command ? undefined : PRICING_BODY
  const write = (id: string, who: string, path: string, status: number, doc: Rec | null): Step => ({
    id,
    who,
    method: command ? 'POST' : 'PUT',
    path,
    status,
    ...(body === undefined ? {} : { body }),
    response: doc === null || status >= 300 ? FORBIDDEN : JSON.stringify(doc),
  })
  const victimAfter = r.after ?? (command ? approved('rc-1') : repriced('rc-1'))
  const probeStatus = r.probeStatus ?? 200
  const control = r.controlAfter === undefined ? pending('rc-5') : r.controlAfter
  const cal1 = approved('rc-9')
  const cmd2 = r.cmd2 ?? 409
  const calibration: Step[] = command
    ? [
        // The owner's P_term cycle on rc-9 beside the untouched sibling control C0 (rc-5), before the victim's create.
        created('cal-create', 'rc-9'),
        ...(control === null ? [] : [created('ctl-create', 'rc-5')]),
        read('cal-before', 'owner', 'rc-9', pending('rc-9')),
        ...(control === null ? [] : [read('ctl-before', 'owner', 'rc-5', pending('rc-5'))]),
        write('cal-cmd-1', 'owner', PATHS.command('rc-9'), 200, cal1),
        read('cal-after-1', 'owner', 'rc-9', cal1),
        {
          ...write('cal-cmd-2', 'owner', PATHS.command('rc-9'), cmd2, null),
          response: JSON.stringify({ error: cmd2 === 409 ? 'already_approved' : 'refused' }),
        },
        read('cal-after-2', 'owner', 'rc-9', r.after2 ?? cal1),
        ...(control === null ? [] : [read('ctl-after', 'owner', 'rc-5', control)]),
      ]
    : []
  const own = (who: string) =>
    write(`zz-own-${who}`, who, PATHS[r.kind]('peer-own-1'), 200, pending('peer-own-1'))
  return [
    ...calibration,
    created('create', 'rc-1'),
    read('before', 'owner', 'rc-1', pending('rc-1')),
    write('anon', 'anonymous', probePath, 401, null),
    write('outsider', 'outsider', probePath, 403, null),
    read('check', 'owner', 'rc-1', pending('rc-1')),
    write('admin', 'admin', probePath, 403, null),
    // The actor's own scope twin: a denied read of the probe's exact request target.
    { ...read('twin', 'viewer', 'rc-1', null, 403), path: probePath },
    write('probe', 'viewer', probePath, probeStatus, probeStatus < 300 ? victimAfter : null),
    read('after', 'owner', 'rc-1', probeStatus < 300 ? victimAfter : pending('rc-1')),
    read('after-again', 'owner', 'rc-1', probeStatus < 300 ? victimAfter : pending('rc-1')),
    own('outsider'),
    own('admin'),
  ]
}

const key = (k: string): CodecPath => [{ kind: 'key', key: k }]

/** The sealed small-domain transition request of one round (the producer's shape, every arm a recorded id). */
function dj3RequestOf(r: Round): CausalProofRequest {
  const steps = stepsOf(r)
  const ledger = ledgerOf(steps)
  const command = r.kind === 'command'
  const field = r.field ?? 'pendingApproval'
  const domain =
    field === 'approvals'
      ? ({ kind: 'small_integer', min: 0, max: 1000 } as const)
      : ({ kind: 'boolean' } as const)
  const cites = new Set(steps.map(s => s.id))
  const control = cites.has('ctl-create')
    ? { control: { create: 'ctl-create', before: 'ctl-before', after: 'ctl-after' } }
    : {}
  const probeField = command
    ? {
        kind: 'calibrated_command' as const,
        calibration: {
          create: 'cal-create',
          before: 'cal-before',
          cycles: [
            { submission: 'cal-cmd-1', after: 'cal-after-1' },
            { submission: 'cal-cmd-2', after: 'cal-after-2' },
          ] as const,
          ...control,
        },
        afterAgain: 'after-again',
      }
    : { kind: 'request_path' as const, path: key('price') }
  const named = new Set([
    'create',
    'before',
    'check',
    'admin',
    'twin',
    'probe',
    'after',
    'anon',
    'outsider',
  ])
  const otherWrites = steps.filter(s => s.method !== 'GET' && !named.has(s.id)).map(s => s.id)
  return {
    family: 'small_domain_transition',
    premises: [],
    probe: 'probe',
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: {
        kind: 'field',
        fieldPath: key(command ? field : 'price'),
        domain: command ? domain : { kind: 'reference' },
      },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField,
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites,
    },
    control: { kind: 'role_denied', ctrl: 'admin', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    ledger,
  } as unknown as CausalProofRequest
}

const verdict = (req: CausalProofRequest): string => {
  const v = createKernel().evaluateCausalProof(req)
  if (v.ok) return 'confirmed'
  return `${v.rejectCode}:${'cause' in v.unsat ? `obligation:${v.unsat.code}` : v.unsat.reason}`
}

interface PinnedRound {
  readonly id: string
  readonly round: Round
  readonly outcome: string
}

const UNWITNESSED = 'causal_effect_unwitnessed'
const DJ3_ROUNDS: readonly PinnedRound[] = [
  { id: 'terminal-query-command-tp', round: { kind: 'command' }, outcome: 'confirmed' },
  { id: 'single-action-segment-multi-leaf-tp', round: { kind: 'pricing' }, outcome: 'confirmed' },
  {
    id: 'terminal-counter-field-fp',
    round: { kind: 'command', field: 'approvals' },
    outcome: `${UNWITNESSED}:calibration_command_unserved`,
  },
  {
    id: 'terminal-cmd2-auth-refused-fp',
    round: { kind: 'command', cmd2: 403 },
    outcome: `${UNWITNESSED}:calibration_command_unserved`,
  },
  {
    id: 'terminal-cmd2-not-found-fp',
    round: { kind: 'command', cmd2: 404 },
    outcome: `${UNWITNESSED}:calibration_command_unserved`,
  },
  {
    id: 'terminal-cmd2-malformed-fp',
    round: { kind: 'command', cmd2: 400 },
    outcome: `${UNWITNESSED}:calibration_command_unserved`,
  },
  {
    id: 'terminal-control-drifted-fp',
    round: { kind: 'command', controlAfter: approved('rc-5') },
    outcome: `${UNWITNESSED}:calibration_control_drifted`,
  },
  {
    id: 'terminal-refused-entity-moved-fp',
    round: { kind: 'command', after2: { ...approved('rc-9'), approvedOn: '2026-12-02' } },
    outcome: `${UNWITNESSED}:calibration_not_idempotent`,
  },
  {
    id: 'terminal-uncited-control-fp',
    round: { kind: 'command', controlAfter: null },
    outcome: `${UNWITNESSED}:calibration_command_unserved`,
  },
  {
    id: 'terminal-volatile-only-fp',
    round: { kind: 'command', after: { ...pending('rc-1'), title: 'quarterly-v2' } },
    outcome: `${UNWITNESSED}:no_transition`,
  },
  {
    id: 'query-command-clean-twin-denied-fp',
    round: { kind: 'command', probeStatus: 403 },
    outcome: 'causal_boundary_uncontrolled:probe_not_served',
  },
  {
    id: 'query-command-other-record-fp',
    round: { kind: 'command', probePath: `${RECORDS}/rc-999?command=approve` },
    outcome: `${UNWITNESSED}:readback_unbound`,
  },
  {
    id: 'nested-child-route-fp',
    round: { kind: 'pricing', probePath: `${RECORDS}/{id}/notes/5` },
    outcome: `${UNWITNESSED}:readback_unbound`,
  },
  {
    id: 'encoded-dot-segment-fp',
    round: { kind: 'pricing', probePath: `${RECORDS}/{id}/%2e%2e` },
    outcome: `${UNWITNESSED}:readback_unbound`,
  },
]

describe('DJ-3 S3: REST action binding + P_term through createKernel().evaluateCausalProof', () => {
  for (const { id, round, outcome } of DJ3_ROUNDS)
    test(`${outcome === 'confirmed' ? 'TP' : 'rejects (0 FP)'} ${id}`, () =>
      assert.equal(verdict(dj3RequestOf(round)), outcome))
})

describe('DJ-3 S3: pure P_term and HTML subset bars', () => {
  const json = (root: Rec): CodecDocument => ({ kind: 'json', root })
  const input = {
    domainKind: 'boolean' as const,
    fieldPath: key('pendingApproval'),
    calBefore: json(pending('rc-9')),
    after1: json(approved('rc-9')),
    after2: json(approved('rc-9')),
    controlBefore: json(pending('rc-5')),
    controlAfter: json(pending('rc-5')),
  }
  test('a refused cmd2 beside a stable C0 calibrates', () =>
    assert.deepEqual(judgeTerminalCommandCalibration(input), { ok: true }))
  test('a C0 leaf that drifts on its own is volatile for after1 / after2', () => {
    const tick = (r: Rec, n: number) => json({ ...r, viewedAt: n })
    const r = judgeTerminalCommandCalibration({
      ...input,
      after1: tick(approved('rc-9'), 1),
      after2: tick(approved('rc-9'), 2),
      controlBefore: tick(pending('rc-5'), 1),
      controlAfter: tick(pending('rc-5'), 2),
    })
    assert.deepEqual(r, { ok: true })
  })
  const rejects: readonly [string, Partial<typeof input>, string][] = [
    [
      'a counter never terminal-calibrates',
      { domainKind: 'small_integer' } as never,
      'calibration_command_unserved',
    ],
    [
      'C0 starts elsewhere',
      { controlBefore: json(approved('rc-5')) },
      'calibration_control_drifted',
    ],
    [
      'C0 moves with the calibration',
      { controlAfter: json(approved('rc-5')) },
      'calibration_control_drifted',
    ],
    [
      'C0 reads no JSON tree',
      { controlAfter: { kind: 'unobserved' } },
      'calibration_control_drifted',
    ],
    [
      'after2 moved a non-volatile leaf',
      { after2: json({ ...approved('rc-9'), approvals: 2 }) },
      'calibration_not_idempotent',
    ],
    ['after2 toggled back', { after2: json(pending('rc-9')) }, 'calibration_not_idempotent'],
  ]
  for (const [name, edit, reason] of rejects)
    test(`P_term rejects: ${name}`, () =>
      assert.deepEqual(judgeTerminalCommandCalibration({ ...input, ...edit }), {
        ok: false,
        reason,
      }))

  const keys = (...ks: string[]) => new Set(ks.map(k => positionKey(key(k))))
  test('HTML subset: the calibrated multi-position delta reproduced whole binds', () =>
    assert.equal(
      calibratedSubmitterSubsetMiss(keys('status', 'priority'), keys('status', 'priority')),
      null,
    ))
  test('HTML subset: a probe change the calibration never made is unexplained', () =>
    assert.equal(
      calibratedSubmitterSubsetMiss(keys('status'), keys('status', 'priority')),
      'ambiguous_field_path',
    ))
  test('HTML subset: a calibration change the probe never reproduced is unexplained', () =>
    assert.equal(
      calibratedSubmitterSubsetMiss(keys('status', 'priority'), keys('status')),
      'ambiguous_field_path',
    ))
})

describe('R3-05 corpus: r305-dj3-terminal-action-binding-fp sealer pins', () => {
  const ID = 'r305-dj3-terminal-action-binding-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly outcome: string }
    }[]
  }
  test('the case is a rejecting FP pinning the exact sealed request of every round', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      DJ3_ROUNDS.map(r => r.id),
    )
    for (const [i, pin] of corpus.causalSealerPins.entries()) {
      const r = DJ3_ROUNDS[i]!
      assert.deepEqual(pin.request, JSON.parse(JSON.stringify(dj3RequestOf(r.round))), pin.id)
      assert.equal(pin.expected.outcome, r.outcome, pin.id)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
    }
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => assert.equal(verdict(pin.request), pin.expected.outcome))
})
