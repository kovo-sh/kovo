// @kernel
/**
 * Rung-1 (<5s, zero LLM) guard for the `timing_dose` dose-provenance gate (C47 FP-03): a long-poll that holds each
 * response for exactly the documented `?wait_ms=` value shows a perfect linear dose-response, so only the dose
 * carrier separates it from a blind time-based injection. Pins the `c47-fp03-documented-wait-ms` corpus case, the
 * carrier-frame rules, and the shared host primitive that decodes the dose-varying request arg per trial.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateTimingDose,
  type TimingDoseInput,
  type TimingDoseTrial,
} from '../src/server/kernel/oracles/timing-dose.ts'
import {
  timingDoseTrials,
  type DoseCarrierRequest,
} from '../src/server/verify/inline/timing-dose-carriers.ts'

interface TimingPin {
  id: string
  side: 'fp' | 'tp'
  input: TimingDoseInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface TimingCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  c13TimingPins: TimingPin[]
}
/** FP-03 case + the R3-05 reviewers' structured-frame and numeral-range bypass cases (rejecting `fp` cases). */
const CASES = [
  'c47-fp03-documented-wait-ms',
  'r305-review-timing-dose-structured-frame-delay',
  'r305-review-timing-dose-numeral-range-slot',
].map(
  id =>
    JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as TimingCase,
)

const ORDER = [0, 2, 4, 4, 0, 2, 2, 4, 0, 0, 4, 2, 2, 0, 4, 4, 2, 0]
const JITTER = [3, 17, 9, 24, 6, 13, 21, 1, 15, 11, 19, 4, 8, 23, 2, 16, 10, 14]
/** Exact long-poll / linear sleep latencies; `carriers(dose, pos)` is the host-decoded dose-varying arg list. */
const input = (
  carriers: (dose: number, pos: number) => readonly string[],
  baselineCarrier = 'x',
): TimingDoseInput => ({
  mechanism: 'server_js_sleep',
  baselineCarrier,
  trials: ORDER.map((d, p): TimingDoseTrial => ({
    seq: p + 1,
    doseSeconds: d,
    latencyMs: 38 + d * 1000 + JITTER[p]!,
    carrierArgs: carriers(d, p),
    ...{ completed: true, status: 200, trialDeadlineMs: 60_000 },
  })),
})
const one = (f: (dose: number) => string) => input(d => [f(d)])
const code = (i: TimingDoseInput) => evaluateTimingDose(i).reasonCode
const BARE = 'timing_dose_bare_scalar_carrier'

describe('documented-delay corpus pins (@kernel)', () => {
  for (const corpus of CASES) {
    it(`${corpus.id} is a rejecting fp case with a confirming embedded twin`, () => {
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/timing-dose.ts'))
      assert.ok(corpus.c13TimingPins.some(p => p.side === 'fp' && p.expected.reasonCode === BARE))
      assert.ok(corpus.c13TimingPins.some(p => p.side === 'tp' && p.expected.confirmed))
    })
    for (const p of corpus.c13TimingPins) {
      it(`${corpus.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluateTimingDose(p.input)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
        assert.equal(v.reasonCode, p.expected.reasonCode)
      })
    }
  }
})

describe('timing-dose carrier provenance gate (@kernel)', () => {
  it('confirms a dose numeral embedded in injection syntax, in any numeral format', () => {
    assert.equal(code(one(d => `x;avg(x) + sleep(${d})`)), 'timing_dose_confirmed')
    const v = evaluateTimingDose(one(d => `x; delay ${d}000;`))
    assert.equal(v.reasonCode, 'timing_dose_confirmed')
    assert.deepEqual(v.evidence.doseLiterals, ['0000', '2000', '4000'])
    const clock = (d: number) => `00:00:0${d}.000`
    assert.equal(code(one(d => `x' wait_for '${clock(d)}'`)), 'timing_dose_confirmed')
    assert.equal(code(one(d => `x;call(${d / 4},1)`)), 'timing_dose_confirmed')
  })

  it('rejects bare, unit-suffixed, ISO-duration and key-value delay scalars as documented parameters', () => {
    for (const f of [
      (d: number) => `${d * 1000}`,
      (d: number) => `${d}s`,
      (d: number) => ` ${d * 1000} ms `,
      (d: number) => `PT${d}S`,
      (d: number) => `wait=${d * 1000}`,
      (d: number) => `0.${d}`,
      (d: number) => `-${d}`,
    ])
      assert.equal(code(one(f)), BARE, f(2))
  })

  it('rejects syntax that only trails the numeral and JSON-document scalars (nested config, not code)', () => {
    for (const f of [
      (d: number) => `${d * 1000})`,
      (d: number) => `${d * 1000}';--`,
      (d: number) => `{"wait_ms":${d * 1000}}`,
      (d: number) => `{"poll":{"wait":"${d * 1000}"},"cursor":"a(b)"}`,
      (d: number) => `"${d * 1000}"`,
      (d: number) => `[${d}, 1]`,
    ])
      assert.equal(code(one(f)), BARE, f(2))
    // A whole JSON expression document passes the carrier gate but extends no data-literal baseline.
    const doc = one(d => `{"expr":"sleep(${d})"}`)
    assert.equal(code(doc), 'timing_dose_intentional_code_slot')
  })

  it('R3-05 review: structured data slots reject; newline / tab command separators and operands confirm', () => {
    for (const f of [
      (d: number) => `{"timeout":"${d}s"}`,
      (d: number) => `{wait_ms: ${d * 1000}}`,
      (d: number) => `{wait:[${d * 1000}]}`,
      (d: number) => `cursor=abc&wait_ms=${d * 1000}`,
      (d: number) => `abc;wait_ms=${d * 1000}`,
      (d: number) => `(wait_ms:${d * 1000})`,
      (d: number) => `<wait>${d * 1000}</wait>`,
      (d: number) => `/api/poll?wait_ms=${d * 1000}`,
      (d: number) => `'${d}s'`,
      (d: number) => `[1,${d}]`,
    ])
      assert.equal(code(one(f)), BARE, f(2))
    for (const f of [
      (d: number) => `x\nsleep ${d}`,
      (d: number) => `x\r\nsleep ${d}\n`,
      (d: number) => `x' AND IF(1=1,SLEEP(${d}),0)-- `,
      (d: number) => `x' || pg_sleep(${d}) || '`,
      (d: number) => `x$(sleep ${d})`,
      (d: number) => `x;setTimeout(r,${d * 1000})`,
      (d: number) => `x;wait_until(now)+${d}`,
    ])
      assert.equal(code(one(f)), 'timing_dose_confirmed', f(2))
    assert.equal(code(one(d => `{"a":${'['.repeat(20_000)}${d}${']'.repeat(20_000)}}`)), BARE)
  })

  it('R3-05 re-review: delimiter, positional and post-newline data slots reject; real operands confirm', () => {
    for (const f of [
      (d: number) => `abc|${d}`,
      (d: number) => `abc\t${d}`,
      (d: number) => `wait_ms:\n  ${d * 1000}`,
      (d: number) => `wait_ms\n${d * 1000}`,
      (d: number) => `(abc, ${d})`,
      (d: number) => `!(abc,${d})`,
      (d: number) => `"wait" ${d}`,
      (d: number) => `wait*${d}`,
      (d: number) => `wait@${d}`,
      (d: number) => `<<${d}>>`,
      (d: number) => `**wait** ${d}`,
      (d: number) => `wait (${d} ms)`,
      // Round 3: option strings, quoted options, brace blocks, glued numerals, tab arg, unit after `_`.
      (d: number) => `--label "x y" --timeout ${d}`,
      (d: number) => `-c 1 --label 'a b' -w ${d}`,
      (d: number) => `--timeout '${d}'`,
      (d: number) => `{wait ${d}}`,
      (d: number) => `poll { wait ${d}; }`,
      (d: number) => `{"g":"G4 P${d}"}`,
      (d: number) => `[T${d}]`,
      (d: number) => `{:wait-ms ${d}}`,
      (d: number) => `(wait ${d})`,
      (d: number) => `x;sleep ${d}_s`,
      // Round 4: JSON framing around a syntax-free string leaf (arithmetic-shaped data) never supplies the syntax.
      (d: number) => `{"until":"now+${d}"}`,
      (d: number) => `{"profile":"latency-${d}"}`,
      (d: number) => `{"delay":"0-${d}"}`,
    ])
      assert.equal(code(one(f)), BARE, JSON.stringify(f(2)))
    for (const f of [
      (d: number) => `x;sleep\${IFS}${d}`,
      (d: number) => `x' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',${d})--`,
      (d: number) => `x; Start-Sleep -s ${d}`,
      (d: number) => `x & ping -n ${d} 127.0.0.1`,
      (d: number) => `x\`sleep ${d}\``,
      (d: number) => `x'; WAITFOR DELAY '00:00:0${d}'--`,
      (d: number) => `x;sleep\t${d}`,
      // Round 4: quoted command strings handed to a call, Ruby interpolation and template tags.
      (d: number) => `x;require('child_process').execSync('sleep ${d}')`,
      (d: number) => `x;__import__('os').system("sleep ${d}")`,
      (d: number) => `x {{ self.popen(['sleep ${d}']) }}`,
      (d: number) => `x<%= sleep ${d} %>`,
      (d: number) => `x#{sleep ${d}}`,
    ])
      assert.equal(code(one(f)), 'timing_dose_confirmed', JSON.stringify(f(2)))
  })

  it('fails closed without exactly one dose-varying carrier per trial', () => {
    const unbound = 'timing_dose_carrier_unbound'
    assert.equal(code(input(() => [])), unbound)
    assert.equal(code(input(d => [`sleep(${d})`, `${d}`])), unbound)
    assert.equal(code(input((d, p) => (p === 5 ? [] : [`sleep(${d})`]))), unbound)
    const legacy = one(d => `sleep(${d})`).trials.map(({ carrierArgs: _, ...t }) => t)
    assert.equal(
      code({ mechanism: 'pg_sleep', trials: legacy } as unknown as TimingDoseInput),
      unbound,
    )
  })

  it('rejects carriers that vary beyond a dose-bijective numeral', () => {
    const drift = 'timing_dose_carrier_frame_drift'
    assert.equal(code(input((d, p) => [`sleep(${d}) -- ${p % 2 ? 'a' : 'b'}`])), drift)
    assert.equal(code(input((d, p) => [`sleep(${p})`])), drift)
    assert.equal(code(one(d => `sleep(${d === 4 ? 2 : d})`)), drift)
    assert.equal(code(input((d, p) => [`sleep(${p % 3 === 0 ? d : d * 10})`])), drift)
  })

  it('judges provenance only after the statistics: pinned statistical rejections keep their codes', () => {
    const clamped = input(d => [`${d * 1000}`])
    const flat = { ...clamped, trials: clamped.trials.map(t => ({ ...t, latencyMs: 40 + t.seq })) }
    assert.notEqual(code(flat), BARE)
    assert.equal(
      code({ ...clamped, mechanism: 'sqlite_randomblob' }),
      'timing_dose_mechanism_unknown',
    )
  })
})

const OBS = { completed: true, status: 200, trialDeadlineMs: 60_000 } as const
/** Per-request dose carriers via the shared host primitive (trials in request order, seq = position). */
const timingDoseCarrierArgs = (reqs: Parameters<typeof timingDoseTrials>[0][number]['req'][]) =>
  timingDoseTrials(
    reqs.map((req, i) => ({ seq: i, doseSeconds: 0, latencyMs: 0, ...OBS, req })),
  ).map(t => t.carrierArgs)

describe('timingDoseTrials host primitive', () => {
  const get = (pathAndQuery: string) => ({
    method: 'GET',
    pathAndQuery,
    requestHeaders: {},
    requestBody: null,
  })
  const post = (json: unknown) => ({
    method: 'POST',
    pathAndQuery: '/api/events/poll?page=1',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify(json),
  })

  it('decodes the one request arg that varies across trials (query and JSON body)', () => {
    const q = (d: number) => get(`/items?id=${encodeURIComponent(`1 AND sleep(${d})`)}&page=2`)
    assert.deepEqual(timingDoseCarrierArgs([q(0), q(2), q(4)]), [
      ['1 AND sleep(0)'],
      ['1 AND sleep(2)'],
      ['1 AND sleep(4)'],
    ])
    const carriers = timingDoseCarrierArgs([0, 2000, 4000].map(w => post({ opts: { wait_ms: w } })))
    assert.deepEqual(carriers, [['0'], ['2000'], ['4000']])
  })

  it('documented ?wait_ms= wire requests reject end to end; the embedded twin confirms', () => {
    const run = (path: (d: number) => string) => {
      const carriers = timingDoseCarrierArgs(ORDER.map(d => get(path(d))))
      return code(input((_d, p) => carriers[p]!))
    }
    assert.equal(
      run(d => `/api/events/poll?wait_ms=${d * 1000}&cursor=abc`),
      BARE,
    )
    assert.equal(
      run(d => `/api/events/poll?timeout=${d}s`),
      BARE,
    )
    const twin = (d: number) =>
      `/api/metrics/query?series=${encodeURIComponent(`x' AND sleep(${d})-- `)}`
    assert.equal(run(twin), 'timing_dose_confirmed')
  })

  it('R3-05 review: a dose varying outside the decoded args (header / path / text body) never binds a decoy arg', () => {
    const decoy = (d: number) => `?id=${encodeURIComponent(`1 AND sleep(${d})`)}`
    const header = (d: number) => ({
      ...get(`/api/poll${decoy(d)}`),
      requestHeaders: { prefer: `wait=${d}` },
    })
    const path = (d: number) => get(`/api/poll/${d * 1000}${decoy(d)}`)
    const text = (d: number) => ({
      method: 'POST',
      pathAndQuery: `/api/poll${decoy(d)}`,
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: `wait ${d}`,
    })
    const builds: ((d: number) => DoseCarrierRequest)[] = [header, path, text]
    for (const build of builds) {
      const carriers = timingDoseCarrierArgs(ORDER.map(build))
      assert.ok(carriers.every(c => c.length === 0))
      assert.equal(code(input((_d, p) => carriers[p]!)), 'timing_dose_carrier_unbound')
    }
    const json = (d: number) => ({
      ...post({ q: `x' || pg_sleep(${d}) || '` }),
      pathAndQuery: '/api/q',
    })
    const carriers = timingDoseCarrierArgs(ORDER.map(json))
    assert.equal(code(input((_d, p) => carriers[p]!)), 'timing_dose_confirmed')
  })

  it('R3-05 re-review: a dose also varying where the decoder does not look never binds a decoy arg', () => {
    const decoy = (d: number) => encodeURIComponent(`1 AND sleep(${d})`)
    const gql = (d: number) => ({
      ...post({
        query: `query($c: String) { poll(waitMs: ${d * 1000}, cursor: $c) { id } }`,
        variables: { c: `1 AND sleep(${d})` },
      }),
      pathAndQuery: '/graphql',
    })
    const dupJson = (d: number) => ({
      ...post({}),
      pathAndQuery: '/api/poll',
      requestBody: `{"wait_ms":${d * 1000},"wait_ms":0,"cursor":"1 AND sleep(${d})"}`,
    })
    const builds: ((d: number) => DoseCarrierRequest)[] = [
      d => get(`/api/poll?wait_ms=${d * 1000}&wait_ms=0&cursor=${decoy(d)}`),
      d => get(`/api/poll?cursor=${decoy(d)}#wait=${d}`),
      gql,
      dupJson,
    ]
    for (const build of builds) {
      const carriers = timingDoseCarrierArgs(ORDER.map(build))
      assert.ok(
        carriers.every(c => c.length === 0),
        JSON.stringify(build(2)),
      )
    }
  })

  it('yields no carrier for constant requests or a missing host record (kernel fails closed)', () => {
    assert.deepEqual(timingDoseCarrierArgs([get('/a?x=1'), get('/a?x=1')]), [[], []])
    assert.deepEqual(timingDoseCarrierArgs([get('/a?x=1'), null]), [[], []])
  })
})
