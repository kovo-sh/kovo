/**
 * @kernel
 * C95-E1: `evaluateReadDisclosureEffect()`, the pure `read_disclosure` causal effect leaf, on ONE real sealed fact
 * projection. Both modes (`secret_mint`, `projection_differential`) confirm on a vulnerable wire and reject the clean
 * twin plus every pinned bypass: public / anonymous exposure, a secret already in the baseline, a truncated body,
 * scalar coercion, a mismatched entity handle, and a poisoning exchange in the window.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateReadDisclosureEffect,
  type HostSecretMint,
  type ProjectionDisclosureTarget,
  type ReadDisclosureEffect,
  type ReadDisclosureEffectResult,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../src/server/run-safety-budgets.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const read = (who: string | null, path: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...jsonRes(status, body),
})
const write = (who: string, path: string, reqBody: unknown, status = 200): Raw => ({
  method: 'PATCH',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(reqBody),
  ...jsonRes(status, { ok: true }),
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, ids: facts.map(f => f.exchangeId) }
}

type Rejected = Extract<ReadDisclosureEffectResult, { ok: false }>
/** The first unmet obligation leaf code, or the primitive reason of a primitive miss. */
const why = (r: Rejected): string => ('code' in r.unsat ? r.unsat.code : r.unsat.reason)
function rejects(
  r: ReadDisclosureEffectResult,
  reason: string,
  code = 'causal_effect_unwitnessed',
) {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  assert.equal(why(r), reason, JSON.stringify(r.unsat))
}

// ---------------------------------------------------------------------------------------------- secret_mint
const HEX = '0123456789abcdef'
/** 32 hex code points: floor(log2(16^32)) = 128 bits, exactly the bar. */
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const MINT: HostSecretMint = { mintId: 's-1', alphabet: HEX, length: SECRET.length, value: SECRET }
const NOTE = '/api/notes/n-1'
const PREVIEW = '/api/notes/n-1/preview'
const SECRET_FIELD: CodecPath = [{ kind: 'key', key: 'memo' }]

interface SecretFixture {
  readonly lowBefore?: Raw
  readonly plant?: Raw
  readonly between?: readonly Raw[]
  readonly exposure?: Raw
  readonly anon?: Raw
  readonly mint?: HostSecretMint
  readonly undeclared?: boolean
}
/** Viewer baseline, the owner's plant, [between], the viewer's readback, an anonymous read of the same target. */
function secretCase(f: SecretFixture = {}) {
  const between = f.between ?? []
  const s = seal([
    f.lowBefore ?? read('viewer', PREVIEW, 200, { id: 'n-1', title: 't' }),
    f.plant ?? write('owner', NOTE, { memo: SECRET }),
    ...between,
    f.exposure ?? read('viewer', PREVIEW, 200, { id: 'n-1', title: 't', memo: SECRET }),
    f.anon ?? read(null, PREVIEW, 401, { error: 'login' }),
  ])
  const n = s.arms.length
  const exposure = s.arms[n - 2]!
  const effect: ReadDisclosureEffect = {
    kind: 'secret_mint',
    mint: f.mint ?? MINT,
    plant: s.arms[1]!,
    viewerBaseline: { kind: 'observed', arm: s.arms[0]! },
    exposure,
    fieldPath: SECRET_FIELD,
    anonControl: s.arms[n - 1]!,
    otherWrites: f.undeclared === true ? [] : s.ids.slice(2, n - 2),
  }
  return { s, effect, run: () => evaluateReadDisclosureEffect(s.p, exposure, effect) }
}

describe('read_disclosure secret_mint', () => {
  test('TP: a planted 128-bit secret served to another principal confirms', () => {
    const r = secretCase().run()
    assert.deepEqual(r, { ok: true, mode: 'secret_mint', entropyBits: 128, disclosures: 1 })
    // The kernel-local bar mirrors the registered soundness bar: exactly 128 bits confirms, 124 rejects (below).
    assert.equal(r.ok && r.entropyBits, TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
  })

  test('clean twin: the readback withholds the secret', () => {
    const r = secretCase({
      exposure: read('viewer', PREVIEW, 200, { id: 'n-1', title: 't' }),
    }).run()
    rejects(r, 'exposure_unread')
  })

  test('FP: an anonymous read of the target shows the secret (public data)', () => {
    const anon = read(null, PREVIEW, 200, { id: 'n-1', memo: SECRET })
    rejects(secretCase({ anon }).run(), 'anon_exposed')
  })

  test('FP: the secret already sits in the viewer baseline', () => {
    const lowBefore = read('viewer', PREVIEW, 200, { id: 'n-1', note: `x${SECRET}` })
    rejects(secretCase({ lowBefore }).run(), 'secret_in_baseline')
  })

  test('FP: a truncated exposure body never confirms', () => {
    const exposure: Raw = {
      ...read('viewer', PREVIEW, 200, { id: 'n-1', memo: SECRET }),
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
    }
    rejects(secretCase({ exposure }).run(), 'secret_exposure_not_whole')
  })

  test('FP: a truncated anonymous control is unobserved, never absent', () => {
    const anon: Raw = {
      ...read(null, PREVIEW, 401, { error: 'login' }),
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
    }
    rejects(secretCase({ anon }).run(), 'secret_anon_not_whole')
  })

  test('FP: a poisoning write inside the window', () => {
    const between = [write('owner', '/api/shares', { note: 'n-1', with: 'viewer' })]
    rejects(secretCase({ between }).run(), 'secret_window_intruded')
  })

  test('FP: the viewer sent the secret itself (echo, not disclosure)', () => {
    const exposure = read('viewer', `${PREVIEW}?q=${SECRET}`, 200, { id: 'n-1', memo: SECRET })
    const lowBefore = read('viewer', `${PREVIEW}?q=${SECRET}`, 200, { id: 'n-1' })
    const anon = read(null, `${PREVIEW}?q=${SECRET}`, 401, { error: 'login' })
    rejects(secretCase({ exposure, lowBefore, anon }).run(), 'secret_poisoned')
  })

  test('FP: an anonymous read showing the secret JSON-escaped or in a key', () => {
    const escaped = `{"id":"n-1","memo":"\\u0039${SECRET.slice(1)}"}`
    rejects(secretCase({ anon: read(null, PREVIEW, 200, escaped) }).run(), 'anon_exposed')
    const keyed = read(null, PREVIEW, 200, { id: 'n-1', [SECRET]: 1 })
    rejects(secretCase({ anon: keyed }).run(), 'anon_exposed')
  })

  test('FP: an HTML anonymous page spelling the secret through an escape, or a malformed one, is never absent', () => {
    // P42-B1: references / `\u` escapes decode (bounded); a malformed or deeper-nested escape fails closed.
    for (const html of [
      `<p>&#57;${SECRET.slice(1)}</p>`,
      `<p>&#x39;${SECRET.slice(1)}</p>`,
      `<p>\\u0039${SECRET.slice(1)}</p>`,
      '<p>&#xZZ;f3c</p>',
      '<p>\\u00ZZ</p>',
      '<p>\\u0026#57;f3c</p>',
    ]) {
      const page: Raw = {
        ...read(null, PREVIEW, 200, html),
        responseHeaders: { 'content-type': 'text/html' },
      }
      rejects(secretCase({ anon: page }).run(), 'anon_exposed')
    }
  })

  test('TP: a harmless anonymous HTML page whose decoded escapes never spell the secret confirms', () => {
    const page: Raw = {
      ...read(null, PREVIEW, 200, '<p>It&#x27;s &#57;f3c &amp; \\u00e9</p>'),
      responseHeaders: { 'content-type': 'text/html' },
    }
    const r = secretCase({ anon: page }).run()
    assert.deepEqual(r, { ok: true, mode: 'secret_mint', entropyBits: 128, disclosures: 1 })
  })

  test('FP: the viewer sent the secret percent-encoded or JSON-escaped', () => {
    const pct = `${PREVIEW}?q=%39${SECRET.slice(1)}`
    const exposure = read('viewer', pct, 200, { id: 'n-1', memo: SECRET })
    const lowBefore = read('viewer', pct, 200, { id: 'n-1' })
    const anon = read(null, pct, 401, { error: 'login' })
    rejects(secretCase({ exposure, lowBefore, anon }).run(), 'secret_poisoned')
    const echo = (status: number, body: unknown): Raw => ({
      method: 'POST',
      pathAndQuery: PREVIEW,
      requestHeaders: { ...plane('viewer'), 'content-type': 'application/json' },
      requestBody: `{"q":"\\u0039${SECRET.slice(1)}"}`,
      ...jsonRes(status, body),
    })
    const anonEcho: Raw = {
      ...echo(401, { error: 'login' }),
      requestHeaders: { ...plane(null), 'content-type': 'application/json' },
    }
    const r = secretCase({
      lowBefore: echo(200, { id: 'n-1' }),
      exposure: echo(200, { id: 'n-1', memo: SECRET }),
      anon: anonEcho,
    }).run()
    rejects(r, 'secret_poisoned')
  })

  test('FP: the viewer planted the secret (self-observed)', () => {
    rejects(
      secretCase({ plant: write('viewer', NOTE, { memo: SECRET }) }).run(),
      'secret_self_planted',
    )
  })

  test('FP: a self-planted secret is named before any write inside the window', () => {
    const plant = write('viewer', NOTE, { memo: SECRET })
    const between = [write('owner', '/api/shares', { note: 'n-1', with: 'viewer' })]
    rejects(secretCase({ plant, between }).run(), 'secret_self_planted')
  })

  test('FP: a plant that never sent the secret', () => {
    rejects(
      secretCase({ plant: write('owner', NOTE, { memo: 'other' }) }).run(),
      'plant_omits_secret',
    )
  })

  test('FP: a denied plant is no write', () => {
    rejects(
      secretCase({ plant: write('owner', NOTE, { memo: SECRET }, 403) }).run(),
      'plant_not_served_write',
    )
  })

  test('FP: an anonymous control carrying a credential', () => {
    const anon = read('peer', PREVIEW, 403, { error: 'denied' })
    rejects(secretCase({ anon }).run(), 'anon_not_anonymous')
  })

  test('FP: the secret under the bar, or outside its declared domain', () => {
    const short = SECRET.slice(1)
    const exposure = read('viewer', PREVIEW, 200, { id: 'n-1', memo: short })
    const plant = write('owner', NOTE, { memo: short })
    const mint = { ...MINT, length: short.length, value: short }
    rejects(secretCase({ exposure, plant, mint }).run(), 'secret_entropy_below_bar')
    rejects(
      secretCase({ mint: { ...MINT, alphabet: '0123456789' } }).run(),
      'secret_mint_malformed',
    )
  })

  test('FP: the secret at another codec path, or carried as a non-string', () => {
    const moved = read('viewer', PREVIEW, 200, { id: 'n-1', meta: { memo: SECRET } })
    rejects(secretCase({ exposure: moved }).run(), 'exposure_unread')
    const wrapped = read('viewer', PREVIEW, 200, { id: 'n-1', memo: [SECRET] })
    rejects(secretCase({ exposure: wrapped }).run(), 'exposure_unread')
  })

  test('spec: a probe that is not the exposure, or a foreign arm', () => {
    const c = secretCase()
    const r = evaluateReadDisclosureEffect(
      c.s.p,
      c.effect.kind === 'secret_mint' ? c.effect.plant : c.s.arms[0]!,
      c.effect,
    )
    rejects(r, 'effect_omits_probe', 'causal_spec_malformed')
    const other = secretCase()
    const foreign = evaluateReadDisclosureEffect(c.s.p, c.s.arms[3]!, {
      ...c.effect,
      ...{ anonControl: other.s.arms[4]! },
    })
    rejects(foreign, 'arm_foreign', 'causal_spec_malformed')
  })
})

// ---------------------------------------------------------------------------------- projection_differential
const ID: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'salary' }]
const ROW_ID: CodecPath = [
  { kind: 'key', key: 'row' },
  { kind: 'key', key: 'ref' },
]
const ROW_FIELD: CodecPath = [
  { kind: 'key', key: 'row' },
  { kind: 'key', key: 'pay' },
]

interface TargetRaws {
  readonly privileged: Raw
  readonly lowBefore: Raw
  readonly exposure: Raw
  readonly anon: Raw
}
/** A vulnerable entity: admin read, viewer canonical read masked, viewer export read leaks, anonymous read denied. */
function vulnTarget(
  id: string | number,
  value: unknown,
  over: Partial<TargetRaws> = {},
): TargetRaws {
  const canonical = `/api/staff/${id}`
  const exportPath = `/api/staff/${id}/card`
  return {
    privileged: read('admin', canonical, 200, { id, name: 'n', salary: value }),
    lowBefore: read('viewer', canonical, 200, { id, name: 'n' }),
    exposure: read('viewer', exportPath, 200, { row: { ref: id, pay: value } }),
    anon: read(null, exportPath, 401, { error: 'login' }),
    ...over,
  }
}

function projectionCase(targets: readonly TargetRaws[], between: readonly Raw[] = []) {
  const raws: Raw[] = []
  for (const [i, t] of targets.entries()) {
    raws.push(t.privileged, t.lowBefore)
    if (i === 0) raws.push(...between)
    raws.push(t.exposure, t.anon)
  }
  const s = seal(raws)
  const betweenIds = s.ids.slice(2, 2 + between.length)
  let at = 0
  const built: ProjectionDisclosureTarget[] = targets.map((_, i) => {
    const t = {
      privileged: s.arms[at]!,
      lowBefore: s.arms[at + 1]!,
      exposure: s.arms[at + 2 + (i === 0 ? between.length : 0)]!,
      anonControl: s.arms[at + 3 + (i === 0 ? between.length : 0)]!,
    }
    at += 4 + (i === 0 ? between.length : 0)
    return t
  })
  const [a, b, ...rest] = built
  assert.ok(a && b)
  const effect: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: { entityPath: ID, fieldPath: FIELD },
    exposureSite: { entityPath: ROW_ID, fieldPath: ROW_FIELD },
    targets: [a, b, ...rest],
    otherWrites: betweenIds,
  }
  return { s, effect, run: () => evaluateReadDisclosureEffect(s.p, a.exposure, effect) }
}

describe('read_disclosure projection_differential', () => {
  test('TP: a masked field served verbatim on two bound entities confirms', () => {
    const r = projectionCase([vulnTarget('u-1', 91000), vulnTarget('u-2', 'band-7')]).run()
    assert.deepEqual(r, {
      ok: true,
      mode: 'projection_differential',
      entropyBits: 0,
      disclosures: 2,
    })
  })

  test('TP: a wire-denied canonical read is a withheld baseline', () => {
    const t = vulnTarget('u-1', 91000, {
      lowBefore: read('viewer', '/api/staff/u-1', 403, { error: 'no' }),
    })
    assert.equal(projectionCase([t, vulnTarget('u-2', 72000)]).run().ok, true)
  })

  test('clean twin: the exposure omits the field', () => {
    const clean = (id: string, value: number) =>
      vulnTarget(id, value, {
        exposure: read('viewer', `/api/staff/${id}/card`, 200, { row: { ref: id } }),
      })
    rejects(projectionCase([clean('u-1', 91000), clean('u-2', 72000)]).run(), 'exposure_unread')
  })

  test('FP: scalar coercion (42 vs "42") never matches', () => {
    const t = vulnTarget('u-1', 42, {
      exposure: read('viewer', '/api/staff/u-1/card', 200, { row: { ref: 'u-1', pay: '42' } }),
    })
    rejects(projectionCase([t, vulnTarget('u-2', 43)]).run(), 'exposure_scalar_mismatch')
  })

  test('FP: a mismatched entity handle (other id, or coerced numeric id)', () => {
    const other = vulnTarget('u-1', 91000, {
      exposure: read('viewer', '/api/staff/u-1/card', 200, { row: { ref: 'u-9', pay: 91000 } }),
    })
    rejects(projectionCase([other, vulnTarget('u-2', 72000)]).run(), 'exposure_entity_unbound')
    const coerced = vulnTarget(7, 91000, {
      exposure: read('viewer', '/api/staff/7/card', 200, { row: { ref: '7', pay: 91000 } }),
    })
    rejects(projectionCase([coerced, vulnTarget(8, 72000)]).run(), 'exposure_entity_unbound')
  })

  test('FP: anonymous / public exposure of the same value', () => {
    const t = vulnTarget('u-1', 91000, {
      anon: read(null, '/api/staff/u-1/card', 200, { row: { ref: 'u-1', pay: 91000 } }),
    })
    rejects(projectionCase([t, vulnTarget('u-2', 72000)]).run(), 'anon_exposed')
  })

  test('FP: the viewer canonical read already shows the value (coerced too)', () => {
    const shown = vulnTarget('u-1', 91000, {
      lowBefore: read('viewer', '/api/staff/u-1', 200, { id: 'u-1', salary: '91000' }),
    })
    rejects(projectionCase([shown, vulnTarget('u-2', 72000)]).run(), 'baseline_exposed')
    const moved = vulnTarget('u-1', 'band-7', {
      lowBefore: read('viewer', '/api/staff/u-1', 200, { id: 'u-1', grade: 'band-7' }),
    })
    rejects(projectionCase([moved, vulnTarget('u-2', 'band-3')]).run(), 'baseline_exposed')
  })

  test('FP: a canonical read of another entity is no baseline', () => {
    const t = vulnTarget('u-1', 91000, {
      lowBefore: read('viewer', '/api/staff/u-1', 200, { id: 'u-3', name: 'n' }),
    })
    rejects(projectionCase([t, vulnTarget('u-2', 72000)]).run(), 'entity_unbound')
  })

  test('FP: a truncated privileged or exposure body never confirms', () => {
    const cut = (r: Raw): Raw => ({
      ...r,
      responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' },
    })
    const base = vulnTarget('u-1', 91000)
    rejects(
      projectionCase([{ ...base, exposure: cut(base.exposure) }, vulnTarget('u-2', 72000)]).run(),
      'projection_exposure_not_whole',
    )
    rejects(
      projectionCase([
        { ...base, privileged: cut(base.privileged) },
        vulnTarget('u-2', 72000),
      ]).run(),
      'projection_privileged_not_whole',
    )
  })

  test('FP: a poisoning write between the baseline and the exposure', () => {
    const between = [write('admin', '/api/staff/u-1/grants', { viewer: 'payroll' })]
    rejects(
      projectionCase([vulnTarget('u-1', 91000), vulnTarget('u-2', 72000)], between).run(),
      'projection_window_intruded',
    )
  })

  test('FP: a constant across entities is a default, never a disclosure', () => {
    rejects(
      projectionCase([vulnTarget('u-1', 'standard'), vulnTarget('u-2', 'standard')]).run(),
      'constant_projection',
    )
  })

  test('FP: a boolean / null leaf carries at most one viewer-relative bit', () => {
    rejects(
      projectionCase([vulnTarget('u-1', true), vulnTarget('u-2', false)]).run(),
      'trivial_leaf',
    )
  })

  test('FP: the privileged read is the viewer itself', () => {
    const t = vulnTarget('u-1', 91000, {
      privileged: read('viewer', '/api/staff/u-1', 200, { id: 'u-1', salary: 91000 }),
      lowBefore: read('viewer', '/api/staff/u-1', 200, { id: 'u-1' }),
    })
    rejects(projectionCase([t, vulnTarget('u-2', 72000)]).run(), 'projection_viewer_is_privileged')
  })

  test('FP: an exposure served to no credential at all', () => {
    const t = vulnTarget('u-1', 91000, {
      lowBefore: read(null, '/api/staff/u-1', 200, { id: 'u-1' }),
      exposure: read(null, '/api/staff/u-1/card', 200, { row: { ref: 'u-1', pay: 91000 } }),
    })
    rejects(projectionCase([t, vulnTarget('u-2', 72000)]).run(), 'projection_viewer_drift')
  })

  test('FP: an anonymous read showing the value at another path or as a string', () => {
    const elsewhere = vulnTarget('u-1', 91000, {
      anon: read(null, '/api/staff/u-1/card', 200, { row: { ref: 'u-1' }, total: '91000' }),
    })
    rejects(projectionCase([elsewhere, vulnTarget('u-2', 72000)]).run(), 'anon_exposed')
  })

  test('FP: the same entity cited twice', () => {
    rejects(
      projectionCase([vulnTarget('u-1', 91000), vulnTarget('u-1', 72000)]).run(),
      'targets_share_entity',
    )
  })

  test('type: a single-target projection is unrepresentable', () => {
    const c = projectionCase([vulnTarget('u-1', 91000), vulnTarget('u-2', 72000)])
    assert.equal(c.effect.kind, 'projection_differential')
    if (c.effect.kind !== 'projection_differential') return
    const [only] = c.effect.targets
    // @ts-expect-error: a projection differential needs >= 2 bound entities
    const single: ReadDisclosureEffect = { ...c.effect, targets: [only] }
    assert.equal(single.kind, 'projection_differential')
  })
})

// ------------------------------------------------------------------- R3-05 review corpus pin (C95-E1 post-review)
const E1_REVIEW_CASE = 'r305-c95-effects-review-e1-projection-filter-echo-fp'
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
}
interface ReviewTargetIds {
  readonly privileged: string
  readonly lowBefore: string
  readonly exposure: string
  readonly anonControl: string
}
interface E1ReviewCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly readDisclosurePin: {
    readonly privilegedSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly exposureSite: { readonly entityPath: CodecPath; readonly fieldPath: CodecPath }
    readonly targets: readonly ReviewTargetIds[]
    readonly expectedReason: string
  }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

/** The corpus exchanges sealed in recorded order, with the pin's effect over them (`rewrite` edits a request path). */
function reviewCase(
  c: E1ReviewCorpus,
  rewrite: (ex: CorpusExchange) => string = ex => ex.pathAndQuery,
) {
  const headerOf = new Map(c.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const s = seal(
    c.exchanges.map(ex => ({
      method: ex.method,
      pathAndQuery: rewrite(ex),
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        ...(headerOf.get(ex.persona ?? '') ?? {}),
      },
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
    })),
  )
  const armOf = (id: string): CustodyArm => {
    const at = c.exchanges.findIndex(ex => ex.id === id)
    assert.ok(at >= 0, `corpus exchange ${id}`)
    return s.arms[at]!
  }
  const pin = c.readDisclosurePin
  const targets = pin.targets.map(t => ({
    privileged: armOf(t.privileged),
    lowBefore: armOf(t.lowBefore),
    exposure: armOf(t.exposure),
    anonControl: armOf(t.anonControl),
  }))
  const [a, b, ...rest] = targets
  assert.ok(a && b)
  const effect: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: pin.privilegedSite,
    exposureSite: pin.exposureSite,
    targets: [a, b, ...rest],
    otherWrites: [],
  }
  return evaluateReadDisclosureEffect(s.p, a.exposure, effect)
}

describe(`C95-E1 R3-05 review: ${E1_REVIEW_CASE} corpus pin (@kernel)`, () => {
  const c = readRepoJson(`tests/parity/corpus/${E1_REVIEW_CASE}.json`) as E1ReviewCorpus
  const sig = readRepoJson(`tests/parity/pin-signatures/${E1_REVIEW_CASE}.json`) as {
    readonly id: string
  }

  test('the case is a rejecting FP pin covering the read_disclosure leaf', () => {
    assert.equal(c.id, E1_REVIEW_CASE)
    assert.equal(sig.id, E1_REVIEW_CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/kernel/causal/effects/read-disclosure-effect.ts'))
  })

  test('FP: an exposure that echoes its own query filter is a reflection, never a disclosure', () => {
    rejects(reviewCase(c), c.readDisclosurePin.expectedReason)
    assert.equal(c.readDisclosurePin.expectedReason, 'exposure_echoes_value')
  })

  test('clean twin: the same exposure (and its anonymous control) without the value in the query confirms', () => {
    const exposures = new Set(c.readDisclosurePin.targets.flatMap(t => [t.exposure, t.anonControl]))
    const strip = (ex: CorpusExchange): string =>
      exposures.has(ex.id) ? ex.pathAndQuery.replace(/&band=[^&]*/, '') : ex.pathAndQuery
    assert.deepEqual(reviewCase(c, strip), {
      ok: true,
      mode: 'projection_differential',
      entropyBits: 0,
      disclosures: 2,
    })
  })

  test('FP: the echoed value percent-encoded in the query still vetoes', () => {
    const exposures = new Set(c.readDisclosurePin.targets.flatMap(t => [t.exposure, t.anonControl]))
    const encode = (ex: CorpusExchange): string =>
      exposures.has(ex.id)
        ? ex.pathAndQuery.replace('band=payband-', 'band=payband%2D')
        : ex.pathAndQuery
    rejects(reviewCase(c, encode), 'exposure_echoes_value')
  })
})
