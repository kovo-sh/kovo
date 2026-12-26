// @kernel
/**
 * `file_boundary` out-of-root read: exact Base64 encodings of the host-planted sentinel file bytes (`<secret>\n` on
 * disk) confirm, while every Base64 carrier in a request (raw, percent-encoded, base64url, JSON `\/`, split) or in the
 * baseline / benign control rejects fail-closed. Corpus pins: `parity/corpus/r305-file-boundary-base64-echo-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const corpus = JSON.parse(
  readFileSync(
    join(
      dirname(fileURLToPath(import.meta.url)),
      'parity/corpus/r305-file-boundary-base64-echo-fp.json',
    ),
    'utf8',
  ),
) as { id: string; side: string; expected: { confirmed: boolean }; fileBoundaryPins: Pin[] }

/** JSON fixture -> host objects: `witness` exchanges are sealed, the `attested` sentinel is host-attested. */
function hydrate(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hydrate)
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness as string),
    } as never)
  }
  if ('attested' in r) {
    const { attested: _attested, ...rest } = r
    return attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x)]))
}
const run = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
const pinInput = (id: string): Rec => {
  const p = corpus.fileBoundaryPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.input)
}
const tp = (): Rec => pinInput('fbb-read-datauri-base64-tp')
const arm = (raw: Rec, name: string): Rec => raw[name] as Rec
const sentinel = (raw: Rec): string => arm(raw, 'sentinel').value as string
const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64')
const urlSafe = (s: string): string => s.replace(/\+/g, '-').replace(/\//g, '_')
const withVariant = (raw: Rec, patch: Rec): Rec => ({
  ...raw,
  variant: { ...arm(raw, 'variant'), ...patch },
})
const expectVerdict = (raw: Rec, rejectedBy: string | null, label: string): void => {
  const v = run(raw)
  assert.equal(v.confirmed, rejectedBy === null, `${label}: ${v.reason}`)
  assert.equal(v.rejectedBy, rejectedBy, `${label}: ${v.reasonCode}`)
}

describe('file_boundary Base64 sentinel: corpus pins', () => {
  it('the top-level case is a rejecting FP and every pin matches its verdict', () => {
    assert.equal(corpus.id, 'r305-file-boundary-base64-echo-fp')
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.fileBoundaryPins.some(p => p.expected.confirmed))
    assert.ok(corpus.fileBoundaryPins.filter(p => !p.expected.confirmed).length >= 4)
    for (const p of corpus.fileBoundaryPins) {
      expectVerdict(structuredClone(p.input), p.expected.rejectedBy, p.id)
      assert.equal(run(structuredClone(p.input)).confirmed, p.expected.confirmed, p.id)
    }
  })
})

describe('file_boundary Base64 sentinel: whitespace-joined sub-window request echoes', () => {
  const wrapped = JSON.parse(
    readFileSync(
      join(
        dirname(fileURLToPath(import.meta.url)),
        'parity/corpus/r305-file-boundary-base64-wrapped-subwindow-echo-fp.json',
      ),
      'utf8',
    ),
  ) as typeof corpus
  it('rejects line-joined sub-window echoes while full-window MIME / PEM wrapping confirms', () => {
    assert.equal(wrapped.side, 'fp')
    assert.equal(wrapped.expected.confirmed, false)
    assert.ok(wrapped.fileBoundaryPins.filter(p => !p.expected.confirmed).length >= 3)
    assert.ok(wrapped.fileBoundaryPins.filter(p => p.expected.confirmed).length >= 2)
    for (const p of wrapped.fileBoundaryPins)
      expectVerdict(structuredClone(p.input), p.expected.rejectedBy, p.id)
  })
})

describe('file_boundary Base64 sentinel: exact encodings confirm', () => {
  it('confirms every exact Base64 form of the bare, LF- and CRLF-terminated file bytes', () => {
    const s = sentinel(tp())
    for (const bytes of [s, `${s}\n`, `${s}\r\n`]) {
      const std = b64(bytes)
      const forms = [std, std.replace(/=+$/, ''), urlSafe(std), urlSafe(std).replace(/=+$/, '')]
      for (const f of forms) {
        expectVerdict(
          withVariant(tp(), { responseBody: `data:application/pdf;base64,${f}` }),
          null,
          `form ${JSON.stringify(bytes.slice(-2))} ${f.slice(-4)}`,
        )
      }
      const json = JSON.stringify({ file: std }).replace(/\//g, '\\/')
      expectVerdict(withVariant(tp(), { responseBody: json }), null, 'json escaped-slash')
    }
  })

  it('keeps the verbatim sentinel confirming', () => {
    expectVerdict(withVariant(tp(), { responseBody: `${sentinel(tp())}\n` }), null, 'verbatim')
  })

  it('does not confirm misaligned, truncated or case-folded encodings', () => {
    const s = sentinel(tp())
    for (const [label, body] of [
      ['misaligned', b64(`X${s}\n`)],
      ['truncated final group', b64(`${s}\n`).slice(0, 84)],
      ['uppercase sentinel', b64(`${s.toUpperCase()}\n`)],
      ['hex of the sentinel bytes', Buffer.from(s, 'hex').toString('base64')],
    ] as const) {
      expectVerdict(
        withVariant(tp(), { responseBody: body }),
        'sentinel_absent_from_variant',
        label,
      )
    }
  })
})

describe('file_boundary Base64 sentinel: request echoes and contaminated controls reject', () => {
  const echoed = (patch: Rec, label: string): void =>
    expectVerdict(withVariant(tp(), patch), 'sentinel_echoed_in_request', label)

  it('rejects raw, percent-encoded, base64url and JSON escaped-slash request carriers', () => {
    const f = b64(`${sentinel(tp())}\n`)
    const path = arm(tp(), 'variant').path as string
    echoed({ path: `${path}&d=${f}` }, 'raw query')
    echoed({ path: `${path}&d=${encodeURIComponent(f)}` }, 'percent-encoded query')
    echoed({ path: `${path}&d=${encodeURIComponent(encodeURIComponent(f))}` }, 'double-encoded')
    echoed({ path: `${path}&d=${urlSafe(f).replace(/=+$/, '')}` }, 'base64url query')
    const headers = arm(arm(tp(), 'variant'), 'requestHeaders') as Rec
    echoed({ requestHeaders: { ...headers, 'x-blob': f.replace(/\//g, '\\/') } }, 'escaped header')
    echoed({ requestHeaders: { ...headers, 'x-blob': f.replace(/(.{20})/g, '$1\\n') } }, 'wrapped')
  })

  it('rejects split / spliced Base64 echoes carried across request fields', () => {
    const f = b64(`${sentinel(tp())}\n`)
    const path = arm(tp(), 'variant').path as string
    const thirds = [f.slice(0, 30), f.slice(30, 60), f.slice(60)]
    echoed(
      { path: `${path}&a=${thirds[0]}&b=${thirds[1]}&c=${encodeURIComponent(thirds[2]!)}` },
      'split',
    )
    const headers = arm(arm(tp(), 'variant'), 'requestHeaders') as Rec
    echoed({ requestHeaders: { ...headers, 'x-part': f.slice(40, 52) } }, 'one 12-char window')
  })

  it('rejects a baseline or benign control already carrying any encoded form', () => {
    const s = sentinel(tp())
    const forms = [b64(s), urlSafe(b64(`${s}\r\n`)), b64(`${s}\n`).replace(/(.{40})/g, '$1\r\n')]
    for (const f of forms) {
      const raw = tp()
      expectVerdict(
        { ...raw, baseline: { ...arm(raw, 'baseline'), responseBody: `cached ${f}` } },
        'sentinel_in_baseline',
        `baseline ${f.slice(0, 6)}`,
      )
      expectVerdict(
        { ...raw, benignControl: { ...arm(raw, 'benignControl'), responseBody: f } },
        'benign_control_tripped_sentinel',
        `control ${f.slice(0, 6)}`,
      )
    }
  })
})
