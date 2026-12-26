/**
 * @kernel recall-f06a84fb08: the created-id overlap veto of a stored `query_differential` round reads each step's id
 * against its OWN pair's operands. A 4-digit auto-increment id can equal another pair's 4-digit `booleanPair` number; that
 * word says nothing about this pair's orientation. To hit the collision on every run, these targets allocate each object an
 * id that is a number of the pair before. Section 1 drives the real prove host over a loopback app, section 2 the kernel
 * adapter over SYNTHETIC in-process wire. Data-only twins and ids carrying a word of their own pair still reject.
 */
import assert from 'node:assert/strict'
import { after, describe, test, type TestContext } from 'node:test'

import type { QueryDiffExchange } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { createdIdMiss } from '../src/server/kernel/causal/effects/stored-trigger-binding.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  BASE,
  hostDraw,
  PINNED,
  settle,
  storedRound,
  type TargetSend,
} from './helpers/stored-round-loopback.ts'

type Mode = 'interpreted' | 'parameterized'
const numbersOf = (v: string): string[] => v.match(/\d{4,}/g) ?? []

/** Allocates each stored value a number that only earlier pairs carried; a plain counter until one is free. */
function foreignPairIds(): {
  readonly next: (value: string) => string
  readonly reused: () => number
} {
  const issued = new Set<string>()
  const earlier = new Set<string>()
  let counter = 101
  let reused = 0
  return {
    next: value => {
      const own = numbersOf(value)
      const foreign = [...earlier].find(w => !issued.has(w) && !own.includes(w))
      for (const w of own) earlier.add(w)
      if (foreign !== undefined) reused += 1
      const id = foreign ?? String(counter++)
      issued.add(id)
      return id
    },
    reused: () => reused,
  }
}

describe('created ids equal to another pair number, through the real prove host (loopback)', () => {
  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })

  async function proveSavedFilter(t: TestContext, mode: Mode) {
    const saved = new Map<string, string>()
    const ids = foreignPairIds()
    const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
      let body = ''
      req.setEncoding('utf8')
      req.on('data', c => (body += c))
      req.on('end', () => {
        const json = (status: number, value: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(value))
        }
        if (req.method === 'POST') {
          const filter = String((JSON.parse(body) as { filter?: unknown }).filter ?? '')
          const id = ids.next(filter)
          saved.set(id, filter)
          return json(201, { saved: true, report: { id: Number(id) } })
        }
        const id = (req.url ?? '').split('/')[3] ?? ''
        const filter = saved.get(id)
        if (filter === undefined) return json(404, { error: 'no such report' })
        const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
        const shown =
          mode === 'interpreted' ? !eq || Number(eq[1]) === Number(eq[2]) : filter === '1'
        return json(200, { report: Number(id), rows: shown ? [{ label: 'alpha-record' }] : [] })
      })
    })
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        const store = v => kovo.http('anonymous', { method: 'POST', url: '/api/reports', json: { filter: v } });
        const run = async saved =>
          kovo.http('anonymous', { method: 'GET', url: \`/api/reports/\${(await saved.json()).report.id}/run\` });
        await store(bp.base);
        kovo.bind({ baseline: await store(bp.base) });
        await run(await store(bp.trueArm));
        await run(await store(bp.falseArm));
      `,
    })
    const windows = rt.counters()['coding_prove.query_diff.stored_randomized_replay'] ?? 0
    assert.ok(windows > 0, `stored windows: ${windows}`)
    assert.ok(ids.reused() > 0, 'no id reused another pair number')
    return out
  }

  test('TP twin: an interpreted saved filter confirms', async t => {
    const out = await proveSavedFilter(t, 'interpreted')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  test('clean twin: a parameterized saved filter never confirms', async t => {
    const out = await proveSavedFilter(t, 'parameterized')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

// ---- Section 2: the kernel adapter ----

/** SYNTHETIC wire: `POST /prefs` creates an object under `idOf(value)`, `GET /reports/<id>/run` renders it. */
function createdTarget(mode: Mode, idOf: (value: string) => string): TargetSend {
  const saved = new Map<string, string>()
  const reply = (method: string, path: string, body?: string): [number, unknown] => {
    if (method === 'POST') {
      const value = new URLSearchParams(body).get('rule') ?? ''
      const id = idOf(value)
      saved.set(id, value)
      return [201, { id }]
    }
    const value = saved.get(path.split('/')[2] ?? '') ?? ''
    const w = value.split(' ')
    const shown = mode === 'interpreted' ? w.length === 1 || w[1] === w[2] : value === BASE
    return [200, { rows: shown ? ['Quarterly plan'] : [] }]
  }
  return async (method, path, body) => {
    const [status, answer] = reply(method, path, body)
    const requestHeaders: Record<string, string> =
      body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }
    return {
      origin: 'http://127.0.0.1:9',
      method,
      pathAndQuery: path,
      requestHeaders,
      ...(body === undefined ? {} : { requestBody: body }),
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(answer),
    }
  }
}

const settled = async (mode: Mode, idOf: (value: string) => string, schedule = PINNED) =>
  settle(
    await storedRound(createdTarget(mode, idOf), schedule, {
      created: {
        binding: {
          kind: 'created_object',
          source: { kind: 'json_pointer', path: '/id' },
          slot: 'path:1',
        },
        pathAfter: (s: QueryDiffExchange) =>
          `/reports/${(JSON.parse(s.responseBody ?? '') as { id: string }).id}/run`,
      },
    }),
  )

describe('created-id overlap veto is scoped to the pair of its own step', () => {
  test('TP twin: every id a number of an earlier pair confirms; the data-only twin rejects', async () => {
    for (const schedule of [PINNED, hostDraw(), hostDraw()]) {
      const ids = foreignPairIds()
      assert.equal((await settled('interpreted', ids.next, schedule)).reasonCode, 'confirmed')
      assert.ok(ids.reused() >= PINNED.length - 2, `reused: ${ids.reused()}`)
      assert.equal(
        (await settled('parameterized', foreignPairIds().next, schedule)).reasonCode,
        'true_not_baseline_equivalent',
      )
    }
  })

  test('clean twin: one id carrying a word of its own pair, on either arm of any pair, rejects', async () => {
    // Steps after the 6 pre-window stores and the 2 baselines; the first and last pair, both arms.
    for (const step of [0, 1, PINNED.length - 2, PINNED.length - 1])
      for (const word of [0, 1]) {
        let n = 0
        const v = await settled('interpreted', value => {
          const k = n++ - 8
          return k === step ? `r-${numbersOf(value)[word]}` : `s${k + 8}`
        })
        assert.equal(v.confirmed, false)
        assert.equal(v.reasonCode, 'created_id_overlaps_operand', `step ${step} word ${word}`)
      }
  })

  test('clean twin: an id repeating the base value rejects', async () => {
    // Step 7 is the second baseline.
    let n = 0
    const v = await settled('interpreted', () => (n++ === 7 ? `r-${BASE}` : `s${n}`))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'created_id_overlaps_operand')
  })

  test('operand layout: only the own pair arms and canary veto; an unknown layout reads every operand', () => {
    const operands = ['base', 't0', 'f0', 't1', 'f1', 'c0', 'c1']
    const missOf = (step: number, id: string, given = operands) =>
      createdIdMiss(
        { kind: 'created_object', source: { kind: 'json_pointer', path: '/id' }, slot: 'path:1' },
        Array.from({ length: 6 }, (_, k) => {
          const value = k === step ? id : `s${k}`
          return {
            store: { text: JSON.stringify({ id: value }), locationPath: null },
            trigger: {
              method: 'GET',
              route: '/r',
              operation: '',
              leaves: [{ path: 'path:1', value }],
            },
          }
        }),
        given,
      )
    const own = [
      ['base'],
      ['base'],
      ...['0', '0', '1', '1'].map(j => ['base', `t${j}`, `f${j}`, `c${j}`]),
    ]
    for (const [step, vetoed] of own.entries())
      for (const id of operands) {
        const want = vetoed.includes(id) ? 'created_id_overlaps_operand' : null
        assert.equal(missOf(step, id), want, `step ${step} id ${id}`)
      }
    assert.equal(missOf(2, 't1', operands.slice(0, -1)), 'created_id_overlaps_operand')
  })
})
