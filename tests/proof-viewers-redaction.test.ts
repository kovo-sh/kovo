/**
 * Proof viewer redaction (display + clipboard): signed-URL / token query secrets stay masked in the
 * "Compare with…" Request row while Reveal is off, values under sensitive keys are redacted whatever their
 * shape, bounded views carry visible truncation markers, and the Control | Variant cells use the same step
 * picker as the inspector's show-cells gate.
 *
 * `proof-viewers.tsx` is a JSX module, so it is transpiled to CommonJS and evaluated with its UI-only
 * imports (hooks, icons, toast, inspector) stubbed; the pure exports under test use only the real model.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import * as format from '../src/components/run/format.ts'
import * as model from '../src/components/run/views/finding-proof-model.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const nodeRequire = createRequire(import.meta.url)

interface ProofViewers {
  redactForClipboard: (value: unknown) => unknown
  diffExchanges: (
    a: unknown,
    b: unknown,
    reveal?: boolean,
  ) => {
    rows: Array<{ key: string; control: string; variant: string }>
    body: Array<{ a: string; b: string }>
  }
  normalizeReceiptComparison: (input: { diff?: unknown }) => {
    paired: boolean
    control: { status: number | null }
    variant: { status: number | null }
  }
}

function loadProofViewers(): ProofViewers {
  const source = readFileSync(join(ROOT, 'src/components/run/views/proof-viewers.tsx'), 'utf8')
  const js = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
    },
  }).outputText
  const stub: object = new Proxy(function stubFn() {}, { get: () => stub, apply: () => stub })
  const real: Record<string, unknown> = {
    './finding-proof-model.ts': model,
    '../format.ts': format,
  }
  const requireShim = (spec: string): unknown =>
    real[spec] ?? (spec === 'react' || spec === 'react/jsx-runtime' ? nodeRequire(spec) : stub)
  const exportsObj: Record<string, unknown> = {}
  new Function('exports', 'require', js)(exportsObj, requireShim)
  return exportsObj as unknown as ProofViewers
}

const pv = loadProofViewers()
const SIG = 'canarySig0a1b2c3d4e5f'
const TOKEN = 'canaryTok9z8y7x6w'
const SIGNED = `/upload/x.zip?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${SIG}&token=${TOKEN}&page=2`

describe('proof viewer redaction', () => {
  it('Compare Request row masks signed-URL and token query secrets unless Reveal is on', () => {
    const a = { method: 'POST', pathAndQuery: SIGNED, status: 200 }
    const b = { method: 'GET', pathAndQuery: `/a?access_token=${TOKEN}`, status: 403 }
    const hidden = pv.diffExchanges(a, b, false).rows.find(r => r.key === 'request')!
    for (const cell of [hidden.control, hidden.variant]) {
      assert.equal(cell.includes(SIG) || cell.includes(TOKEN), false, cell)
    }
    assert.ok(
      hidden.control.includes('X-Goog-Algorithm=GOOG4-RSA-SHA256') &&
        hidden.control.includes('page=2'),
      'benign params survive',
    )
    const shown = pv.diffExchanges(a, b, true).rows.find(r => r.key === 'request')!
    assert.ok(
      shown.control.includes(SIG) && shown.variant.includes(TOKEN),
      'Reveal shows the verbatim request',
    )
  })

  it('values under sensitive keys are redacted for clipboard whatever their shape', () => {
    const out = pv.redactForClipboard({
      'set-cookie': ['sid=abc123; Path=/'],
      password: { value: 'hunter2-plain' },
      Authorization: ['Bearer opaque'],
      headers: { cookie: { sid: 'abc123' } },
      note: 'fine',
      empty: null,
    }) as Record<string, unknown>
    assert.equal(out['set-cookie'], model.REDACTED)
    assert.equal(out.password, model.REDACTED)
    assert.equal(out.Authorization, model.REDACTED)
    assert.deepEqual(out.headers, { cookie: model.REDACTED })
    assert.equal(out.note, 'fine')
    assert.equal(out.empty, null)
    assert.equal(
      JSON.stringify(out).includes('abc123') || JSON.stringify(out).includes('hunter2'),
      false,
    )
  })

  it('bounded views end with a visible truncation marker', () => {
    const arr = pv.redactForClipboard(Array.from({ length: 503 }, (_, i) => i)) as unknown[]
    assert.equal(arr.length, 501)
    assert.equal(arr[500], '[… 3 more items]')
    const long = Array.from({ length: 45 }, (_, i) => `line ${i}`).join('\n')
    const d = pv.diffExchanges({ body: long }, { body: 'x' })
    assert.equal(d.body.length, 41)
    assert.equal(d.body[40]!.a, '[… 5 more lines]')
  })

  it('Control | Variant cells and the show-cells gate use the same step pair', () => {
    const diff = {
      stepStatuses: [
        { role: 'control', status: 403 },
        { role: 'probe', status: 200 },
        { role: 'probe', status: 500 },
      ],
    }
    const pair = model.pickControlVariantSteps(diff)
    assert.equal(pair?.variant.status, 500, 'last variant-role step')
    const cmp = pv.normalizeReceiptComparison({ diff })
    assert.deepEqual([cmp.paired, cmp.control.status, cmp.variant.status], [true, 403, 500])
    const statusless = { stepStatuses: [{ role: 'control' }, { role: 'probe' }] }
    assert.equal(model.hasStepPair(statusless), false)
    assert.equal(
      pv.normalizeReceiptComparison({ diff: statusless }).paired,
      false,
      'cells never render when the gate says no',
    )
  })
})
