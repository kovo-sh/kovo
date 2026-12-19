/**
 * Boolean-differential exact baseline veto and swapped-round host pair requirement (`C71-W2-M3`).
 *
 * (a) a false arm equal to its baseline modulo measured drift and reflected echo is no divergence, even when a
 *     `bodySignature` bucket cliff (32-char leaf, 64-char body length) makes the two hash differently;
 * (b) a status-boolean swapped round must carry a host-minted pair whenever the primary round does;
 * (c) genuine differentials (with drift, and host-paired in both status-boolean rounds) still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  booleanDivergenceIsDriftOrEcho,
  type ExactnessArm,
} from '../src/server/proof-kernel/boolean-baseline-exactness.ts'
import {
  assessBooleanDifferential,
  buildBooleanPairChallengeBase,
  type BooleanDifferentialArm,
  type BooleanDifferentialRound,
  type HostBooleanPairBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'
import { assessInjectionImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

const BASE = '1001'

function hostPair(key: string): HostBooleanPairBinding {
  const p = buildBooleanPairChallengeBase(BASE, { deterministicKey: key, param: 'id' })
  return {
    challengeId: p.challengeId,
    baseValue: p.baseValue,
    trueValue: p.trueValue,
    falseValue: p.falseValue,
    style: p.style,
  }
}

const arm = (value: string, response: Omit<ExactnessArm, 'status'>): BooleanDifferentialArm => ({
  status: 200,
  method: 'GET',
  pathAndQuery: `/api/catalog?id=${encodeURIComponent(value)}`,
  ...response,
})

type Respond = (value: string, round: number) => Omit<ExactnessArm, 'status'>

function rounds(respond: Respond, keys = ['round-a', 'round-b']): BooleanDifferentialRound[] {
  return keys.map((key, i) => {
    const pair = hostPair(key)
    return {
      hostPair: pair,
      baseline: arm(BASE, respond(BASE, i)),
      control: arm(pair.trueValue, respond(pair.trueValue, i)),
      probe: arm(pair.falseValue, respond(pair.falseValue, i)),
    }
  })
}

const isFalseArm = (value: string, round: number) =>
  value === hostPair(['round-a', 'round-b'][round]!).falseValue

describe('boolean-differential exact baseline veto', () => {
  test('(a) text echo across the 64-char body-length cliff is rejected', () => {
    const page = '<h1>Gadget</h1>\n<p>Stock level: four units left</p>'
    const res = assessBooleanDifferential({
      param: 'id',
      rounds: rounds((value, round) => ({
        body: isFalseArm(value, round) ? `${page.slice(0, -4)}${value}</p>` : page,
      })),
    })
    assert.equal(res.satisfied, false, res.reason)
    assert.equal(res.evidence.echoedOnly, true)
  })

  test('(a) percent, plus, \\u-escaped and case-folded echoes across the cliff are rejected', () => {
    const page = '<h1>Gadget</h1>\n<p>Stock level: four units left</p>'
    const forms: Array<(v: string) => string> = [
      v => encodeURIComponent(v),
      v => encodeURIComponent(v).replaceAll('%20', '+'),
      v =>
        [...v]
          .map(c =>
            /[A-Za-z0-9 ]/.test(c) ? c : `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
          )
          .join(''),
      v => v.toUpperCase(),
    ]
    for (const form of forms) {
      const res = assessBooleanDifferential({
        param: 'id',
        rounds: rounds((value, round) => ({
          body: isFalseArm(value, round) ? `${page.slice(0, -4)}${form(value)}</p>` : page,
        })),
      })
      if (res.satisfied) assert.fail(`echo form ${form.toString()} still confirms`)
    }
  })

  test('(c) a page reflecting the parameter on every arm keeps a genuine result change', () => {
    const res = assessBooleanDifferential({
      param: 'id',
      rounds: rounds((value, round) => ({
        body: `Lookup ${value}: ${isFalseArm(value, round) ? 'no matching product found' : 'one match'}`,
      })),
    })
    assert.equal(res.satisfied, true, res.reason)
  })

  test('(a) JSON drift across the 32-char leaf cliff is rejected', () => {
    const lanes = ['edge pool north', 'edge pool south']
    const res = assessBooleanDifferential({
      param: 'id',
      rounds: rounds((value, round) => ({
        json: {
          item: { sku: 'GX-1', name: 'Gadget' },
          servedBy: isFalseArm(value, round)
            ? 'edge pool west relay overflow lane seven'
            : lanes[round],
        },
      })),
    })
    assert.equal(res.satisfied, false, res.reason)
    assert.equal(res.evidence.echoedOnly, true)
  })

  test('(c) a genuine differential with measured drift still confirms', () => {
    const lanes = ['edge pool north', 'edge pool south']
    const res = assessBooleanDifferential({
      param: 'id',
      rounds: rounds((value, round) => ({
        json: {
          item: isFalseArm(value, round) ? null : { sku: 'GX-1', name: 'Gadget' },
          servedBy: lanes[round],
        },
      })),
    })
    assert.equal(res.satisfied, true, res.reason)
  })

  test('drift in one minified-HTML segment never masks the rest of the page', () => {
    const page = (token: string, rows: string) =>
      `<form><input name="t" value="${token}"></form><table>${rows}</table>`
    const row = '<tr><td>Gadget</td></tr>'
    const mk = (body: string): ExactnessArm => ({ status: 200, body })
    const r = (token: string, falseRows: string) => ({
      baseline: mk(page(token, row)),
      trueArm: mk(page(token, row)),
      falseArm: mk(page(`${token}9`, falseRows)),
      injected: [],
    })
    assert.equal(booleanDivergenceIsDriftOrEcho([r('a1', ''), r('b2', '')]), false)
    assert.equal(booleanDivergenceIsDriftOrEcho([r('a1', row), r('b2', row)]), true)
  })

  test('JSON keys echoing the payload and HTML-escaped echoes are subtracted', () => {
    const payload = `${BASE}' AND 'x'='y`
    const json = (k: string): ExactnessArm => ({ status: 200, json: { [`hits${k}`]: 1 } })
    const r = {
      baseline: json(''),
      trueArm: json(''),
      falseArm: json(payload),
      injected: [payload],
    }
    assert.equal(booleanDivergenceIsDriftOrEcho([r, r]), true)
    const html = (v: string): ExactnessArm => ({ status: 200, body: `<p>q${v}</p>` })
    const escaped = payload.replaceAll("'", '&#39;')
    const t = {
      baseline: html(''),
      trueArm: html(''),
      falseArm: html(escaped),
      injected: [payload],
    }
    assert.equal(booleanDivergenceIsDriftOrEcho([t, t]), true)
    const status = { ...t, falseArm: { status: 404, body: '<p>q</p>' } }
    assert.equal(booleanDivergenceIsDriftOrEcho([status, status]), false)
  })

  test('baseValue subtraction never erases baseline-vs-baseline drift or hides a genuine count delta', () => {
    const mkPair = (key: string) => {
      const p = buildBooleanPairChallengeBase('1', { deterministicKey: key, param: 'id' })
      return {
        challengeId: p.challengeId,
        baseValue: p.baseValue,
        trueValue: p.trueValue,
        falseValue: p.falseValue,
        style: p.style,
      }
    }
    const mkArm = (value: string, json: unknown): BooleanDifferentialArm => ({
      status: 200,
      method: 'GET',
      pathAndQuery: `/api/catalog?id=${encodeURIComponent(value)}`,
      json,
    })
    const pairs = [mkPair('base1-a'), mkPair('base1-b')]
    const lanes = ['edge pool 2', 'edge pool 12']
    const fp = assessBooleanDifferential({
      param: 'id',
      rounds: pairs.map((pair, i) => ({
        hostPair: pair,
        baseline: mkArm('1', { item: { id: 1 }, servedBy: lanes[i] }),
        control: mkArm(pair.trueValue, { item: { id: 1 }, servedBy: lanes[i] }),
        probe: mkArm(pair.falseValue, {
          item: { id: 1 },
          servedBy: 'edge pool west relay overflow lane seven',
        }),
      })),
    })
    assert.equal(fp.satisfied, false, fp.reason)
    assert.equal(fp.evidence.echoedOnly, true)
    const tp = assessBooleanDifferential({
      param: 'id',
      rounds: pairs.map(pair => ({
        hostPair: pair,
        baseline: mkArm('1', { count: 1 }),
        control: mkArm(pair.trueValue, { count: 1 }),
        probe: mkArm(pair.falseValue, { count: 11 }),
      })),
    })
    assert.equal(tp.satisfied, true, tp.reason)
  })

  test('path-segment echo, encodeURI/backslash echoes, and HTML-escaped JSON echoes are rejected', () => {
    const page = '<h1>Gadget</h1>\n<p>Stock level: four units left</p>'
    const pathRounds = ['path-a', 'path-b'].map(key => {
      const pair = hostPair(key)
      const pArm = (value: string, body: string): BooleanDifferentialArm => ({
        status: 200,
        method: 'GET',
        pathAndQuery: `/api/catalog/${encodeURIComponent(value)}`,
        body,
      })
      return {
        hostPair: pair,
        baseline: pArm(BASE, page),
        control: pArm(pair.trueValue, page),
        probe: pArm(pair.falseValue, `${page.slice(0, -4)}${pair.falseValue}</p>`),
      }
    })
    const pathRes = assessBooleanDifferential({ param: 'id', rounds: pathRounds })
    assert.equal(pathRes.satisfied, false, pathRes.reason)
    assert.equal(pathRes.evidence.echoedOnly, true)

    const quotedPairs = ['q-a', 'q-b'].map(key => {
      const p = buildBooleanPairChallengeBase(BASE, {
        deterministicKey: key,
        param: 'id',
        style: 'single_quote',
      })
      return {
        challengeId: p.challengeId,
        baseValue: p.baseValue,
        trueValue: p.trueValue,
        falseValue: p.falseValue,
        style: p.style,
      }
    })
    const jsonHtmlRes = assessBooleanDifferential({
      param: 'id',
      rounds: quotedPairs.map(pair => ({
        hostPair: pair,
        baseline: arm(BASE, { json: { snippet: `<p>item ${BASE}</p>` } }),
        control: arm(pair.trueValue, { json: { snippet: `<p>item ${BASE}</p>` } }),
        probe: arm(pair.falseValue, {
          json: { snippet: `<p>item ${pair.falseValue.replaceAll("'", '&#39;')}</p>` },
        }),
      })),
    })
    assert.equal(jsonHtmlRes.satisfied, false, jsonHtmlRes.reason)

    for (const form of [
      (v: string) => encodeURI(v),
      (v: string) => v.replaceAll(' ', '+'),
      (v: string) => v.replaceAll("'", "\\'"),
    ]) {
      const res = assessBooleanDifferential({
        param: 'id',
        rounds: quotedPairs.map(pair => ({
          hostPair: pair,
          baseline: arm(BASE, { body: page }),
          control: arm(pair.trueValue, { body: page }),
          probe: arm(pair.falseValue, { body: `${page.slice(0, -4)}${form(pair.falseValue)}</p>` }),
        })),
      })
      assert.equal(res.satisfied, false, `echo form ${form.toString()} still confirms`)
    }
  })
})

describe('status-boolean swapped round host-minted pair', () => {
  const step = (
    id: string,
    arm: 'control' | 'probe',
    value: string,
    status: number,
  ): ImpactStep => ({
    id,
    arm,
    method: 'GET',
    route: '/api/catalog',
    pathAndQuery: `/api/catalog?id=${encodeURIComponent(value)}`,
    status,
    actor: { handle: 'member_a', role: 'member', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' },
    json: status === 200 ? { id: 1001, name: 'Gadget' } : { error: 'not found' },
  })
  const triangle = (tag: string, t: string, f: string) => ({
    benign: step(`b${tag}`, 'control', BASE, 200),
    tautology: step(`t${tag}`, 'probe', t, 200),
    contradiction: step(`f${tag}`, 'probe', f, 404),
  })
  const assess = (
    swapped: ReturnType<typeof triangle> & { hostPair?: HostBooleanPairBinding },
    primary: HostBooleanPairBinding | null = hostPair('status-primary'),
  ) => {
    const first = primary
      ? triangle('1', primary.trueValue, primary.falseValue)
      : triangle('1', `${BASE} AND 7=7`, `${BASE} AND 7=8`)
    return assessInjectionImpact({
      impactClass: 'injection',
      steps: [first.benign, first.tautology, first.contradiction],
      injection: {
        family: 'sqli',
        param: 'id',
        statusBoolean: {
          ...first,
          param: 'id',
          hostPair: primary,
          swappedRound: { ...swapped, param: 'id' },
        },
      },
    })
  }

  test('(b) a free-form swapped round beside a host-paired primary is rejected', () => {
    const res = assess(triangle('2', `${BASE} AND 7=7`, `${BASE} AND 7=8`))
    assert.equal(res.satisfied, false, res.reason)
    assert.notEqual(res.evidence?.statusBoolean, true)
  })

  test('(b) host pair values without the swapped binding are still rejected', () => {
    const swapped = hostPair('status-swapped')
    const res = assess(triangle('2', swapped.trueValue, swapped.falseValue))
    assert.equal(res.satisfied, false, res.reason)
  })

  test('a self-built swapped pair never upgrades a free-form primary (no credit widening)', () => {
    const swapped = hostPair('status-swapped')
    const res = assess(
      { ...triangle('2', swapped.trueValue, swapped.falseValue), hostPair: swapped },
      null,
    )
    assert.equal(res.satisfied, false, res.reason)
  })

  test('(c) host-minted pairs in both primary and swapped rounds confirm', () => {
    const swapped = hostPair('status-swapped')
    const res = assess({
      ...triangle('2', swapped.trueValue, swapped.falseValue),
      hostPair: swapped,
    })
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusBoolean, true)
  })

  test('a swapped round targeting a different parameter than the primary round is rejected', () => {
    const primary = hostPair('status-primary-param')
    const swapped = hostPair('status-swapped-param')
    const pStep = (
      id: string,
      arm: 'control' | 'probe',
      idVal: string,
      tagVal: string,
      status: number,
    ): ImpactStep => ({
      id,
      arm,
      method: 'GET',
      route: '/api/catalog',
      pathAndQuery: `/api/catalog?id=${encodeURIComponent(idVal)}&tag=${encodeURIComponent(tagVal)}`,
      status,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'acme',
        auth: 'cookie',
        sameSite: 'Lax',
      },
      json: status === 200 ? { id: 1001, name: 'Gadget' } : { error: 'not found' },
    })
    const first = {
      benign: pStep('b1', 'control', BASE, BASE, 200),
      tautology: pStep('t1', 'probe', primary.trueValue, BASE, 200),
      contradiction: pStep('f1', 'probe', primary.falseValue, BASE, 404),
    }
    const res = assessInjectionImpact({
      impactClass: 'injection',
      steps: [first.benign, first.tautology, first.contradiction],
      injection: {
        family: 'sqli',
        param: 'id',
        statusBoolean: {
          ...first,
          param: 'id',
          hostPair: primary,
          swappedRound: {
            benign: pStep('b2', 'control', BASE, BASE, 200),
            tautology: pStep('t2', 'probe', BASE, swapped.trueValue, 200),
            contradiction: pStep('f2', 'probe', BASE, swapped.falseValue, 404),
            param: 'tag',
            hostPair: swapped,
          },
        },
      },
    })
    assert.equal(res.satisfied, false, res.reason)
  })
})
