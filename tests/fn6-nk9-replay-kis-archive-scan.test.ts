/**
 * Replay fidelity of sanitized Kernel-Input Snapshots (rung 1, `<5s`, $0). Each row pairs the case that must survive
 * with its clean twin:
 *   - a rejected `query_differential` round records who sent its arms, so a volatile round can open an advisory lead and a
 *     stable safe twin never does; a capsule with no sender record stays actorless;
 *   - every named credential of a text body seals to an equality-preserving fingerprint on the capsule and in the
 *     reviewer's view: distinct secrets stay distinct, one shared default stays one value;
 *   - a credential handle on a URL path carries the fingerprint of the body that issued it, never a route word;
 *   - a large clean archive member persists, a secret anywhere in it (a window edge included) withholds the bytes.
 */
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'
import { describe, it } from 'node:test'
import { settleQueryDifferentialRound } from '../src/server/kernel/index.ts'
import {
  KIS_SECRET_SCAN_OVERLAP_BYTES,
  KIS_SECRET_SCAN_WINDOW_BYTES,
} from '../src/server/run-safety-budgets.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { createWireLeadAccumulator } from '../src/server/verify/leads/lead-admission.ts'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  isAnonymousKisFact,
  servesAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  type ArmSender,
  armSenderOf,
  type ArmSenders,
} from '../src/server/verify/replay/kis-arm-sender.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffExchangesOf,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  redactKeepingCanaries,
  sanitizeKisBinaryCustody,
  scanKisBytes,
} from '../src/server/verify/replay/kis-wire-fidelity.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import {
  decidingRound,
  type QueryDiffExchange,
  sixArmRound,
} from './helpers/query-diff-canaries.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const FP = /^kis-fp-(?:[0-9a-f]{16}|[g-v]{16})$/

/** Persisted through the production writer and read back through the single reader. */
function persisted(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  let row: KernelInputSnapshotInsert | undefined
  const store = {
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      row = insert
      return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '2026-12-26T00:00:00Z' }
    },
  }
  assert.ok(saveKernelInputSnapshot(store, snapshot, { runId: 'run-1' }).saved && row)
  const read = readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(row.exchanges))
  assert.ok(read.ok)
  return read.snapshot
}

describe('query_differential arm senders', () => {
  /** A six-arm round whose operands change no answer; `drift`: the repeated baseline and the false arms do. */
  const roundOf = (drift: boolean) => {
    const read = (exchangeId: string, seq: number, id: string): QueryDiffExchange => ({
      exchangeId,
      seq,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/rows?${new URLSearchParams({ id })}`,
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"rows":[{"id":1,"label":"alpha-record"}]}',
    })
    const arm = (a: string, b: string, holds: boolean) =>
      `1' AND '${a} ${b}'='${holds ? `${a} ${b}` : `${b} ${a}`}`
    const canary = (value: string) => ({ kind: 'host_minted', value, entropyBits: 64 }) as const
    const round = sixArmRound({
      vulnClass: 'sqli_boolean',
      baseline: read('base', 1, '1'),
      pair1: {
        trueStep: read('t1', 2, arm('qk7vwa', 'zt4mpe', true)),
        falseStep: read('f1', 3, arm('qk7vwa', 'zt4mpe', false)),
      },
      pair2: {
        falseStep: read('f2', 4, arm('hx9rdu', 'bn3cyo', false)),
        trueStep: read('t2', 5, arm('hx9rdu', 'bn3cyo', true)),
      },
      roundCanaries: { round_1: canary('qk7vwa zt4mpe'), round_2: canary('hx9rdu bn3cyo') },
    })
    if (!drift) return round
    const { base_2, false_1, false_2 } = round.arms
    const drifted = { responseBody: '{"rows":[{"id":1,"label":"other-record"}]}' }
    const arms = {
      ...round.arms,
      base_2: { ...base_2, ...drifted },
      false_1: { ...false_1, ...drifted },
      false_2: { ...false_2, ...drifted },
    }
    return { ...round, arms }
  }
  const PERSONA = armSenderOf({ actorPersona: 'reader', actorTenant: 'tenant-a' })
  const capsule = (drift: boolean, sender: ArmSender | null) => {
    const round = roundOf(drift)
    const senders: ArmSenders =
      sender === null
        ? {}
        : Object.fromEntries(queryDiffExchangesOf(round).map(e => [e.exchangeId, sender]))
    return persisted(
      captureQueryDifferentialSnapshot(round, settleQueryDifferentialRound(round), senders),
    )
  }
  const select = (snapshot: KernelInputSnapshotV1) => {
    const leads = createWireLeadAccumulator([])
    leads.add({ id: 'row', snapshot })
    return leads.select([])
  }

  it('a volatile round binds to its persona and opens one advisory lead', () => {
    const snapshot = capsule(true, PERSONA)
    assert.equal(snapshot.reasonCode, 'ambiguous_baseline_volatile')
    for (const f of snapshot.facts)
      assert.deepEqual([f.actorPersona, f.actorTenant], ['reader', 'tenant-a'])
    const { leads, drops } = select(snapshot)
    assert.deepEqual(
      leads.map(l => l.reasonCode),
      ['ambiguous_baseline_volatile'],
    )
    assert.equal(drops.get('probe_operation_unbound'), undefined)
  })

  it('the stable clean twin is read as safe and opens no lead', () => {
    const snapshot = capsule(false, PERSONA)
    assert.equal(snapshot.reasonCode, 'false_arm_not_differs')
    const { leads, wireVetoes } = select(snapshot)
    assert.deepEqual(leads, [])
    assert.deepEqual(
      wireVetoes.map(v => v.vulnClass),
      ['query_differential'],
    )
  })

  it('a capsule with no sender record stays actorless and unbound', () => {
    const snapshot = capsule(true, null)
    for (const f of snapshot.facts) {
      assert.equal(f.anonServeEligibility, 'actorless_capsule')
      assert.equal(isAnonymousKisFact(snapshot, f), false)
    }
    const { leads, drops } = select(snapshot)
    assert.deepEqual([leads.length, drops.get('probe_operation_unbound')], [0, 1])
  })

  it('an anonymous sender is a real anonymous serve; a blank persona is unrecorded', () => {
    const anonymous = armSenderOf({ actorPersona: 'anon', actorTenant: null })
    assert.deepEqual(anonymous, { kind: 'anonymous' })
    const snapshot = capsule(true, anonymous)
    const [first] = snapshot.facts
    assert.ok(first && isAnonymousKisFact(snapshot, first) && servesAnonymously(first))
    assert.deepEqual(armSenderOf({ actorPersona: ' ', actorTenant: null }), { kind: 'unrecorded' })
  })

  it('a malformed sender record refuses the capsule', () => {
    const snapshot = capsule(true, PERSONA)
    const scenario = { ...snapshot.scenario, senders: { base: { kind: 'persona' } } }
    const raw = JSON.stringify({ ...snapshot, scenario })
    assert.equal(readKernelInputSnapshot(raw, () => null).ok, false)
  })
})

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: 1,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/keys',
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  actorPersona: 'alice',
  actorTenant: 't-a',
  ...over,
})
const snapshotOf = (
  facts: readonly KisFact[],
  opId: string | null = 'GET /api/keys',
): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId,
  outcome: 'rejected',
  reasonCode: 'probe_not_substantive',
  failedStage: null,
  facts,
  personas: [],
  claims: { mode: 'read', probe: 'a', anonControls: [], controls: [], transcript: ['a', 'b'] },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'probe_not_substantive',
    rejectedBy: 'tenancy',
    reason: 'x',
  },
})

describe('credential fields of text bodies', () => {
  const bodies = (a: string, b: string) =>
    snapshotOf([
      fact({ exchangeId: 'a', responseBody: a }),
      fact({ exchangeId: 'b', responseBody: b }),
    ])
  /** The named member of both bodies, in the capsule and as the reviewer's renderer prints it. */
  const readings = (s: KernelInputSnapshotV1, key: string): string[][] => {
    const member = (text: string) => String((JSON.parse(text) as Record<string, unknown>)[key])
    const { facts, canaries } = reviewerFactsOf(s)
    return [
      sanitizeKernelInputSnapshot(s).facts.map(f => member(f.responseBody ?? '')),
      facts.map(f =>
        member(
          f.response.kind === 'full' ? redactKeepingCanaries(f.response.text, canaries) : '{}',
        ),
      ),
    ]
  }

  it('distinct secrets stay distinct under every credential key, and no raw byte is kept', () => {
    for (const key of ['api_key', 'token', 'secret', 'password', 'otp']) {
      const s = bodies(`{"${key}":"Alpha-value-01"}`, `{"${key}":"Bravo-value-02"}`)
      for (const [a, b] of readings(s, key)) {
        assert.match(a!, FP, key)
        assert.match(b!, FP, key)
        assert.notEqual(a, b, key)
      }
      assert.ok(!JSON.stringify(reviewerFactsOf(s)).includes('Alpha-value'))
    }
  })

  /** Live and sanitized-replay verdicts of a round whose true and false arms differ in the `api_key` served alone. */
  const keyedRound = (onTrue: string, onFalse: string) => {
    const read = (exchangeId: string, seq: number, id: string, api_key: string) => ({
      ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', status: 200 },
      pathAndQuery: `/keys?${new URLSearchParams({ id })}`,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ api_key }),
    })
    const pair = (n: number, [t, f]: readonly [number, number], a: string, b: string) => ({
      trueStep: read(`t${n}`, t, `1' AND '${a} ${b}'='${a} ${b}`, onTrue),
      falseStep: read(`f${n}`, f, `1' AND '${a} ${b}'='${b} ${a}`, onFalse),
    })
    const canary = (value: string) => ({ kind: 'host_minted', value, entropyBits: 64 }) as const
    const round = decidingRound(
      sixArmRound({
        vulnClass: 'sqli_boolean',
        baseline: read('base', 1, '1', onTrue),
        pair1: pair(1, [2, 3], 'qk7vwa', 'zt4mpe'),
        pair2: pair(2, [5, 4], 'hx9rdu', 'bn3cyo'),
        roundCanaries: { round_1: canary('qk7vwa zt4mpe'), round_2: canary('hx9rdu bn3cyo') },
      }),
    )
    const live = settleQueryDifferentialRound(round)
    const replay = evaluateSnapshot(
      sanitizeKernelInputSnapshot(captureQueryDifferentialSnapshot(round, live, {})),
    )
    assert.ok(replay)
    return { live, replay }
  }

  it('TP twin: a round that differs in a served key alone confirms live and on sanitized replay', () => {
    const { live, replay } = keyedRound('Alpha-value-01', 'Bravo-value-02')
    assert.equal(live.confirmed, true, live.reason)
    assert.equal(replay.confirmed, true, replay.reason)
  })

  it('clean twin: one shared default key stays one constant value', () => {
    const { live, replay } = keyedRound('Shared-default-9', 'Shared-default-9')
    assert.deepEqual([live.confirmed, replay.confirmed], [false, false])
    assert.equal(replay.rejectedBy, 'false_arm_not_differs')
    const s = bodies('{"api_key":"Shared-default-9"}', '{"api_key":"Shared-default-9"}')
    for (const [a, b] of readings(s, 'api_key')) assert.equal(a, b)
  })

  it('form and multipart fields of the reviewer view seal like the JSON member', () => {
    const boundary = 'nk9Boundary'
    const part = `--${boundary}\r\nContent-Disposition: form-data; name="api_key"\r\n\r\n`
    const s = snapshotOf([
      fact({ exchangeId: 'a', requestBody: '{"api_key":"Alpha-value-01"}' }),
      fact({
        exchangeId: 'b',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'api_key=Alpha-value-01&page=2',
      }),
      fact({
        exchangeId: 'c',
        requestHeaders: { 'content-type': `multipart/form-data; boundary=${boundary}` },
        requestBody: `${part}Alpha-value-01\r\n--${boundary}--\r\n`,
      }),
    ])
    const [json, form, multipart] = reviewerFactsOf(s).facts.map(f =>
      f.request.kind === 'full' ? f.request.text : '',
    )
    const { api_key: seal } = JSON.parse(json!) as { api_key: string }
    assert.match(seal, FP)
    assert.equal(form, `api_key=${seal}&page=2`)
    assert.equal(multipart, `${part}${seal}\r\n--${boundary}--\r\n`)
  })
})

describe('credential handles on URL paths', () => {
  const OP = 'PATCH /api/shares/{token}'
  const capsule = (
    field: string,
    value: string,
    path: string,
    opId: string | null = OP,
    extra: Partial<KisFact> = {},
  ) =>
    sanitizeKernelInputSnapshot(
      snapshotOf(
        [
          fact({
            exchangeId: 'a',
            path: '/api/issue',
            responseBody: JSON.stringify({ [field]: value }),
            responseJson: { [field]: value },
          }),
          fact({ exchangeId: 'b', method: 'PATCH', path, ...extra }),
        ],
        opId,
      ),
    )
  const issued = (s: KernelInputSnapshotV1, field: string) =>
    (s.facts[0]!.responseJson as Record<string, string>)[field]!

  it('the handle carries the fingerprint of the body that issued it, whatever it looks like', () => {
    for (const value of ['shr_9f2Kd81LmQ', 'quiet-summer-picnic', 'été-au-jardin']) {
      const path = `/api/shares/${encodeURIComponent(value)}`
      const s = capsule('share_token', value, path, OP, {
        responseHeaders: { location: `${path}?tab=members` },
        responseJson: { slug: value },
      })
      const seal = issued(s, 'share_token')
      assert.match(seal, FP)
      const [, probe] = s.facts
      assert.equal(probe!.path, `/api/shares/${seal}`)
      assert.equal(probe!.responseHeaders!.location, `/api/shares/${seal}?tab=members`)
      assert.deepEqual(probe!.responseJson, { slug: seal }, 'one value, one seal on every plane')
      assert.ok(!JSON.stringify(s.facts).includes(value))
      assert.deepEqual(sanitizeKernelInputSnapshot(s), s, 'idempotent')
    }
  })

  it('clean twin: another principal’s handle never reads as the issued one', () => {
    const s = capsule('share_token', 'quiet-summer-picnic', '/api/shares/loud-winter-parade')
    assert.equal(s.facts[1]!.path, '/api/shares/loud-winter-parade')
    const both = sanitizeKernelInputSnapshot(
      snapshotOf(
        ['shr_9f2Kd81LmQ', 'shr_7c3Pe55VxR'].map((share_token, i) =>
          fact({
            exchangeId: `x${i}`,
            path: `/api/shares/${share_token}`,
            responseJson: { share_token },
          }),
        ),
        OP,
      ),
    )
    assert.notEqual(both.facts[0]!.path, both.facts[1]!.path)
  })

  it('a short value, an object id or a route word of the operation is never replaced', () => {
    for (const [value, path, opId] of [
      ['1', '/api/shares/1', OP],
      ['shares', '/api/shares/7', OP],
      ['10400233', '/api/shares/10400233', OP],
      ['subscriptions', '/api/subscriptions/7', 'PATCH /api/subscriptions/{id}'],
    ] as const) {
      const s = capsule('secret', value, path, opId)
      assert.equal(s.facts[1]!.path, path)
      assert.match(issued(s, 'secret'), FP)
    }
  })

  it('a token the untemplated operation spells is still sealed on every plane, never in its slot alone', () => {
    const value = 'mx7f3a2c'
    const path = `/api/shares/${value}`
    const s = capsule('secret', value, path, `PATCH ${path}`, { responseJson: { id: value } })
    const seal = issued(s, 'secret')
    assert.equal(s.facts[1]!.path, `/api/shares/${seal}`)
    assert.deepEqual(s.facts[1]!.responseJson, { id: seal })
  })

  it('a host canary in a credential slot stays verbatim on the path', () => {
    const canary = 'kovo-canary-7f3a9c21d4e8'
    const input = snapshotOf(
      [fact({ exchangeId: 'a', path: `/api/shares/${canary}`, responseJson: { token: canary } })],
      OP,
    )
    const mint = {
      ...{ value: canary, purpose: 'victim', ownerPersona: 'alice', ownerTenant: 't-a' },
      ...{ mintedInExchangeId: 'a', mintedSeq: 1 },
    }
    const s = sanitizeKernelInputSnapshot({ ...input, canaries: [mint] })
    assert.deepEqual(s.facts, input.facts)
  })
})

describe('binary secret scan', () => {
  const ROW = 'id,name\n1,widget\n'
  const SECRET = '{"password":"hunter2hunter2"}'
  const CANARY = 'kovo-canary-7f3a9c21d4e8'
  const MIB = 1024 * 1024
  const rows = (bytes: number) => ROW.repeat(Math.ceil(bytes / ROW.length)).slice(0, bytes)
  const at = (text: string, i: number, insert: string) =>
    text.slice(0, i) + insert + text.slice(i + insert.length)
  const scan = (text: string, keep: readonly string[] = []) =>
    scanKisBytes(Buffer.from(text, 'latin1'), keep).kind
  const large = rows(5 * MIB)

  it('a clean member past the redactor’s input ceiling persists byte-identical', () => {
    const zip = zipOf([
      { name: 'export.csv', data: Buffer.from(at(large, 4.5 * MIB, CANARY)), deflate: true },
    ]).toString('base64')
    assert.deepEqual(sanitizeKisBinaryCustody(zip, false, [CANARY]), {
      responseBodyBase64: zip,
      responseBodyTruncated: false,
    })
  })

  it('a secret withholds the archive wherever it lies, every window edge included', () => {
    const step = KIS_SECRET_SCAN_WINDOW_BYTES - KIS_SECRET_SCAN_OVERLAP_BYTES
    const edges = [
      KIS_SECRET_SCAN_WINDOW_BYTES,
      KIS_SECRET_SCAN_WINDOW_BYTES - KIS_SECRET_SCAN_OVERLAP_BYTES / 2,
      step,
      2 * step,
    ]
    for (const edge of [...edges.map(e => e - 12), large.length - SECRET.length])
      assert.equal(scan(at(large, edge, SECRET)), 'secret', String(edge))
    const zip = gzipSync(Buffer.from(at(large, 4.5 * MIB, SECRET)))
    assert.deepEqual(sanitizeKisBinaryCustody(zip.toString('base64'), false, []), {
      responseBodyBase64: '',
      responseBodyTruncated: true,
    })
  })

  it('a canary or literal cut by a window edge is no secret', () => {
    for (const field of [`"token": "${CANARY}",\n`, '"token": true,\n']) {
      assert.equal(scan(field, [CANARY]), 'clean')
      const cutInValue = KIS_SECRET_SCAN_WINDOW_BYTES - '"token": "'.length - 2
      assert.equal(scan(at(large, cutInValue, field), [CANARY]), 'clean', field)
    }
  })

  it('an unreadable archive is unscannable, never reported as a secret', () => {
    const cut = zipOf([{ name: 'a.csv', data: Buffer.from(ROW), deflate: true }]).subarray(0, 40)
    assert.deepEqual(scanKisBytes(cut, []), { kind: 'unscannable', reason: 'archive_unreadable' })
  })

  it('bytes the broker masked at equal length persist; a leftover secret beside a mask does not', () => {
    const mask = '*'.repeat(14)
    for (const masked of [
      `\x00\xff{"password":"${mask}"}\x00`,
      `\x00\xffapi_key=${mask}\x00rest`,
      `\x00\xffAuthorization: Bearer ${mask}\r\nok`,
      `\x00\xffCookie: sid=${mask}\r\nok`,
      `\x00\xff${mask}`,
    ])
      assert.equal(scan(masked), 'clean', masked)
    for (const leftover of [
      `api_key=${mask}hunter2hunter2`,
      `Cookie: sid=${mask}; session_id=hunter2hunter2`,
      `password: ${mask} hunter2hunter2`,
      `{"password":"${mask}","api_key":"hunter2hunter2"}`,
    ])
      assert.equal(scan(leftover), 'secret', leftover)
  })
})
