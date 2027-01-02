// @kernel
/**
 * `normalizePathTemplate` folds an 8..15 char hex segment to `:id` only when it mixes a digit with a hex letter.
 *
 *   - TP: two short mixed-hex objects of one route decode to one operation, so `archive_entry_traversal` binds its
 *     control and an async `out_of_root_read` binds its per-job readback; `out_of_root_read` arms confirm too;
 *   - FP: letters-only words, tokens under 8 chars, non-hex tokens and differing literal segments stay distinct
 *     operations; a readback id the variant never handed back, another object, and another page stay unbound.
 *
 * The rejecting route pins run on `archive_entry_traversal`: `out_of_root_read` arms may also bind by a shared literal
 * mount (`readArmsUnbound`), whatever the fold does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { targetsExactObject } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { pageRoute } from '../src/server/kernel/support/browser-page-route.ts'
import { deleteHeld } from '../src/server/kernel/support/delete-held.ts'
import {
  bindEvidence,
  operationRequirement,
} from '../src/server/kernel/support/evidence-binding.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly input: Rec
}
const ORIGIN = 'https://app-a.example.test'
const [HEX_A, HEX_B] = ['a1b2c3d4', '9876543a']

const corpus = (name: string): Record<string, Pin[]> =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${name}.json`, import.meta.url), 'utf8'))
const pinIn = (pins: readonly Pin[] | undefined, id: string): Rec => {
  const pin = pins?.find(p => p.id === id)
  assert.ok(pin, `missing pin ${id}`)
  return pin.input
}
const ARCHIVE_PINS = corpus('c54-k4-archive-entry-traversal-fp').fileBoundaryPins
const READ_TP = pinIn(
  corpus('r3-05-file-boundary-sentinel-fp').fileBoundaryPins,
  'fb-read-clean-tp',
)
const ASYNC_TP = pinIn(
  corpus('r305-async-readback-foreign-job-fp').kernelPins,
  'afj-settled-readback-tp',
)

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested` sentinels are host-attested. */
function hydrate(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hydrate)
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    const hostWitness = createHostVerifiedExchangeWitness(witness as string)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (r.attested === true) {
    const { attested: _attested, ...rest } = r
    return attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x)]))
}
const run = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
/** A corpus round with some arms' request paths replaced. */
const withPaths = (input: Rec, paths: Readonly<Record<string, string>>): Rec => {
  const raw = structuredClone(input)
  for (const [arm, path] of Object.entries(paths)) (raw[arm] as Rec).path = path
  return raw
}
const archive = (
  control: string,
  variant: string,
  pin = 'c54-k4-zip-streamed-cross-principal-tp',
) => run(withPaths(pinIn(ARCHIVE_PINS, pin), { benignControl: control, variant }))

const rest = (pathAndQuery: string) => ({ origin: ORIGIN, method: 'GET', pathAndQuery })
const sameOperation = (a: string, b: string): boolean =>
  bindEvidence([operationRequirement(rest(a), rest(b))]).bound

function assertUnbound(control: string, variant: string): void {
  const label = `${control} vs ${variant}`
  assert.equal(sameOperation(control, variant), false, label)
  const v = archive(control, variant)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'control_operation_unbound', label)
}
/** Every segment stays literal, and every pair of them names two operations. */
function assertLiteral(segments: readonly string[]): void {
  for (const [k, segment] of segments.entries()) {
    const path = `/api/${segment}`
    assert.equal(normalizePathTemplate(path), path)
    for (const other of segments.slice(k + 1)) assertUnbound(path, `/api/${other}`)
  }
}

describe('short mixed-hex path ids: TP file_boundary', () => {
  const PAIRS = [
    [HEX_A, HEX_B],
    ['1a2b3c4d5e', '9f8e7d6c5b'],
    ['A1B2C3D4', '1a2b3c4d5e6f7a8'], // upper case; the 15 char bound
  ] as const

  for (const [a, b] of PAIRS) {
    const [control, variant] = [`/api/files/${a}`, `/api/files/${b}`]
    it(`${a} / ${b} fold to one operation and both modes confirm; clean twins reject`, () => {
      for (const path of [control, variant])
        assert.equal(normalizePathTemplate(path), '/api/files/:id')
      assert.equal(sameOperation(control, variant), true)

      const zip = archive(control, variant)
      assert.equal(zip.confirmed, true, zip.reason)
      assert.equal(zip.mode, 'archive_entry_traversal')
      for (const [pin, code] of [
        ['c54-k4-zip-safe-nested-dotdot-fp', 'archive_no_escaping_entry'],
        ['c54-k4-zip-static-traversal-control-fp', 'archive_control_contaminated'],
        ['c54-k4-zip-self-download-fp', 'archive_self_download'],
      ] as const)
        assert.equal(archive(control, variant, pin).rejectedBy, code)

      const paths = { baseline: '/api/files/0f1e2d3c', benignControl: control, variant }
      const read = run(withPaths(READ_TP, paths))
      assert.equal(read.confirmed, true, read.reason)
      assert.equal(read.mode, 'out_of_root_read')
      const clean = withPaths(READ_TP, paths)
      ;(clean.variant as Rec).responseBody = 'quarterly report body'
      assert.equal(run(clean).rejectedBy, 'sentinel_absent_from_variant')
    })
  }

  it('the 16 char digest and pure-digit folds are unchanged', () => {
    for (const id of ['abcdefabcdefabcd', '0123456789abcdef', '7', '12345678', '123456789012345'])
      assert.equal(normalizePathTemplate(`/api/files/${id}`), '/api/files/:id', id)
    assert.equal(normalizePathTemplate('/api/abcdefabcdefabc'), '/api/abcdefabcdefabc')
  })
})

describe('short mixed-hex path ids: FP operation binding', () => {
  it('1: letters-only 8..15 char hex words stay literal', () => {
    assertLiteral(['deadbeef', 'cafebabe', 'decaffed', 'feedface', 'feedback'])
  })

  it('2: mixed hex under 8 chars stays literal', () => {
    assertLiteral(['a1b2c3d', '1a2b3c4', 'v2a1', 'c0ffee', 'f00d123'])
  })

  it('3: a segment holding any non-hex char stays literal', () => {
    assertLiteral(['v1a2b3c4', 'v9e8d7c6', 'a1b2c3g4', 'usr_a1b2c3d4', 'a1b2c3d4.html'])
  })

  it('4: a differing literal verb or prefix beside folded ids is another operation', () => {
    assertUnbound(`/api/files/${HEX_A}/preview`, `/api/files/${HEX_B}/download`)
    assertUnbound(`/api/public/${HEX_A}`, `/api/private/${HEX_B}`)
  })
})

describe('short mixed-hex path ids: FP 5 async readback', () => {
  const [CONTROL_JOB, VARIANT_JOB] = [HEX_A, '5e6f7a8b']
  /** The corpus async round over short hex job ids; the variant series reads `readJob`. */
  const asyncRound = (readJob: string): Rec => {
    const raw = structuredClone(ASYNC_TP)
    for (const [arm, job] of [
      ['baseline', '0f1e2d3c'],
      ['benignControl', CONTROL_JOB],
      ['variant', VARIANT_JOB],
    ] as const)
      (raw[arm] as Rec).responseBody = JSON.stringify({ job, state: 'queued' })
    const series = raw.asyncReadback as { controlSeries: Rec[]; variantSeries: Rec[] }
    for (const r of series.controlSeries) r.path = `/api/jobs/${CONTROL_JOB}/out`
    for (const r of series.variantSeries) r.path = `/api/jobs/${readJob}/out`
    return raw
  }

  it('confirms the job the variant trigger handed back', () => {
    const v = run(asyncRound(VARIANT_JOB))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('rejects a job the variant trigger never handed back', () => {
    const v = run(asyncRound(HEX_B))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'control_surface_mismatch')
    assert.equal(v.evidence.detail, 'readback_id_not_from_variant')
  })
})

describe('short mixed-hex path ids: FP 6 exact-object isolation', () => {
  const [ITEM_A, ITEM_B] = [`/api/items/${HEX_A}`, `/api/items/${HEX_B}`]
  type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
  const call = (method: string, path: string, who: string, status: number, body: Rec): Raw => ({
    method,
    pathAndQuery: path,
    requestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
  })
  const factsOf = (raws: readonly Raw[]): FactExchange[] => {
    const facts = buildEvidenceFactGraph({
      exchanges: raws.map((raw, i) => ({
        origin: ORIGIN,
        ...raw,
        exchangeId: `x${i}`,
        seq: i + 1,
        sentOrder: 10 * i + 1,
        doneOrder: 10 * i + 5,
      })),
    }).exchanges
    return raws.map((_, i) => facts.find(f => f.exchangeId.startsWith(`x${i}`))!)
  }

  it('the two items share an operation, and neither binds as the other object', () => {
    const facts = factsOf([ITEM_A, ITEM_B].map(p => call('GET', p, 'owner', 200, { ok: true })))
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const [a, b] = facts.map(f => p.arm(f))
    assert.ok(a && b)
    const bind = (x: typeof a, dimension: 'operation' | 'object') =>
      p.view.bind(a.ref, x.ref, [dimension], { baseline: null })
    assert.equal('kind' in bind(b, 'operation'), false)
    const miss = bind(b, 'object')
    assert.ok('kind' in miss && miss.kind === 'miss')
    assert.equal(miss.dimension, 'object')

    const citation = (path: string) => ({
      exchangeId: path,
      origin: ORIGIN,
      method: 'GET',
      path,
      status: 200,
      actorPersona: 'prober',
      actorTenant: 'tenant-b',
    })
    const exact = (path: string) =>
      bindEvidence([
        {
          dimension: 'object',
          via: 'exact_id',
          claimObjectId: HEX_A,
          citation: citation(path),
          targetsObject: (ex, id) => targetsExactObject(ex as never, id, undefined, true),
        },
      ])
    assert.equal(exact(ITEM_A).bound, true)
    const other = exact(ITEM_B)
    assert.ok(!other.bound)
    assert.equal(other.reason, 'object_not_exact')
  })

  it('delete-held: a later read of the sibling item is no read of the deleted one', () => {
    const held = (later: string): boolean => {
      const facts = factsOf([
        call('GET', ITEM_A, 'owner', 200, { id: HEX_A }),
        call('DELETE', ITEM_A, 'prober', 200, { ok: true }),
        call('GET', ITEM_A, 'owner', 404, { error: 'not_found' }),
        call('GET', later, 'owner', 200, { title: 'served' }),
      ])
      const p = projectFactEvidence(facts, sealLiveEvidenceView)
      const readback = p?.arm(facts[2]!)
      assert.ok(p && readback)
      return deleteHeld(p, readback, readback)
    }
    assert.equal(held(ITEM_B), true)
    assert.equal(held(ITEM_A), false)
  })

  it('write-held: a later read of the sibling item neither reverts nor stands in for the written one', () => {
    const held = (later: string): boolean => {
      const exchanges = factsOf([
        call('GET', ITEM_A, 'owner', 200, { id: HEX_A, title: 'old' }),
        call('PATCH', ITEM_A, 'prober', 200, { id: HEX_A, title: 'new-value' }),
        call('GET', ITEM_A, 'owner', 200, { id: HEX_A, title: 'new-value' }),
        call('GET', later, 'owner', 200, { title: 'old' }),
      ])
      return transcriptWriteHeld({
        exchanges,
        before: exchanges[0]!,
        probe: exchanges[1]!,
        readback: exchanges[2]!,
        targetId: HEX_A,
        controls: [],
        stillShown: f => (f.responseBody ?? '').includes('new-value'),
      })
    }
    assert.equal(held(ITEM_B), true)
    assert.equal(held(ITEM_A), false)
  })
})

describe('short mixed-hex path ids: FP 7 browser_exec page route', () => {
  it('a letters-only or short stem stays its own page', () => {
    for (const stem of ['deadbeef', 'cafebabe', 'a1b2c3d', '1a2b3c4'])
      assert.equal(pageRoute(`/temp/${stem}.svg`), `/temp/${stem}.svg`)
  })

  it('a mixed-hex stem folds with its extension kept literal', () => {
    for (const stem of [HEX_A, HEX_B]) assert.equal(pageRoute(`/temp/${stem}.svg`), '/temp/:id.svg')
    assert.notEqual(pageRoute(`/temp/${HEX_A}.svg`), pageRoute(`/temp/${HEX_A}.html`))
  })
})
