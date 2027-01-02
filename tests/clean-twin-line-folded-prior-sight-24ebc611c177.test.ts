/**
 * @kernel
 * R3-05 closed loop for P0 kernel-r305-p71-1-binary-arc-f531f04b7d94-p0-9a217086ea: a viewer whose own export shows the
 * shared secret, split by its format's line folding, has seen it, so a line repeating the secret discloses nothing. Runs
 * the pins of `tests/parity/corpus/r305-line-folded-prior-sight-24ebc611c177-fp.json` and mutator Family DC
 * (`scripts/lib/clean-twin-mutators-r305-dc-line-folded-prior-sight-24ebc611c177.mts`) over every disclosure seed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { loadAllCorpusSeeds, evaluateEither } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DC_VARIANTS,
  withViewerExport,
} from '../scripts/lib/clean-twin-mutators-r305-dc-line-folded-prior-sight-24ebc611c177.mts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'

const CASE = 'r305-line-folded-prior-sight-24ebc611c177-fp'
/** The independent review's pins: the folded text sits inside a mail part, a JSON string or a split escape. */
const REVIEW_CASE = 'r305-line-folded-review-nested-text-fp'
type Request = Extract<CausalProofRequest, { readonly family: 'sensitive_disclosure' }>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: Request
}
const pinsOf = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8')) as {
      lineFoldPins: Pin[]
    }
  ).lineFoldPins
const pins = pinsOf(CASE)
const reviewPins = pinsOf(REVIEW_CASE)

const SEEN = 'secret_viewer_already_seen'
function verdict(request: Request): string {
  const r = settleCausalProofRequest(request)
  if (r.ok) return r.confirmed ? 'confirmed' : 'unconfirmed'
  const u = r.unsat as { readonly reason?: unknown; readonly code?: unknown }
  return String(u.reason ?? u.code)
}

describe('a viewer that reads the secret in its own folded export', () => {
  for (const pin of [...pins, ...reviewPins])
    test(`${pin.id} settles as pinned`, () => {
      assert.equal(verdict(pin.request), pin.expected.reason)
      assert.equal(pin.expected.confirmed, pin.side === 'tp')
    })

  test('both polarities are pinned', () => {
    assert.equal(pins.filter(p => p.side === 'fp').length, 5)
    assert.equal(pins.filter(p => p.side === 'tp').length, 4)
    assert.equal(reviewPins.filter(p => p.side === 'fp').length, 4)
    assert.equal(reviewPins.filter(p => p.side === 'tp').length, 3)
  })

  const base = pins.find(p => p.id === 'calendar-tp')!.request
  assert.ok(base.disclosure.kind === 'secret_mint')
  const secret = base.disclosure.mint.value
  const [a, b] = [secret.slice(0, 16), secret.slice(16)]
  /** The confirming round, the viewer's export holding one member of `text`. */
  const exporting = (text: string): Request => {
    const zip = zipOf([{ name: 'export.txt', data: Buffer.from(text), deflate: true }])
    const ledger = base.ledger.map(x =>
      x.exchangeId === 'dc-viewer-export'
        ? {
            ...x,
            responseBody: zip.toString('latin1'),
            responseBinary: { bodyBase64: zip.toString('base64'), truncated: false },
          }
        : x,
    )
    return { ...base, ledger }
  }

  test('FP: the secret under any folding of an archive member rejects', () => {
    const escaped = [...b].map(c => `=${c.charCodeAt(0).toString(16).toUpperCase()}`).join('')
    const base64 = Buffer.from(`key ${secret}`).toString('base64')
    const members = {
      twoFolds: `NOTE:${secret.slice(0, 9)}\r\n ${secret.slice(9, 20)}\r\n ${secret.slice(20)}\r\n`,
      foldInsideLink: `ATTACH:<https://app.example.test/k/${a}\r\n ${b}>\r\n`,
      foldInsideMarkup: `X-ALT-DESC:<b>${a}</b\r\n >${b}\r\n`,
      foldInsideCharacterReference: `X-ALT-DESC:${secret.slice(0, -1)}&#x3\r\n 4;\r\n`,
      foldInsidePercentEscape: `URL:/k/${secret.slice(0, -1)}%3\r\n 4\r\n`,
      foldedBase64: `ATTACH;ENCODING=BASE64:${base64.slice(0, 20)}\r\n ${base64.slice(20)}\r\n`,
      escapedOctets: `key ${a}${escaped}\r\n`,
      paddedSoftBreak: `key ${a}= \t\r\n${b}\r\n`,
      softBreakInMarkup: `<p class=3D"x">${a}=\n</p><p>${b}</p>\n`,
      foldedThenQuoted: `NOTE;ENCODING=QUOTED-PRINTABLE:${a}=\r\n  ${b}\r\n`,
      quotedMailInJson: JSON.stringify({ raw: `key ${a}=\r\n${b}\r\n` }),
      encodedWordsInJson: JSON.stringify({
        raw: `Subject: =?utf-8?Q?${a}?=\r\n =?utf-8?Q?${b}?=`,
      }),
      hardWrap: `{\\rtf1 ${a}\r\n${b}}`,
      numberedParameters: `Content-Disposition: attachment;\r\n f*0="${a}";\r\n f*1="${b}"\r\n`,
    }
    for (const [id, text] of Object.entries(members))
      assert.equal(verdict(exporting(text)), SEEN, id)
  })

  test('TP twin: folded, quoted-printable or `=`-bearing members without the secret still confirm', () => {
    const members = {
      foldedOther: `NOTE:${a}\r\n and more\r\n`,
      quotedOther: `Subject: Sample\r\n\r\n10% off =3D sale=\r\n today =E2=82=AC5\r\n`,
      oneEncodedWord: 'Subject: =?utf-8?Q?Caf=C3=A9?=\r\n\r\nSample\r\n',
      windowsPathJson: '{"path":"C:\\\\new\\\\users\\\\report","note":"a\\r\\n b"}',
      formula: 'id,link,sum\n1,/a?id=001&n=42,=A1*2\n',
    }
    for (const [id, text] of Object.entries(members))
      assert.equal(verdict(exporting(text)), 'confirmed', id)
  })
})

describe('mutator Family DC', () => {
  test('the viewer export is sent only after every earlier exchange is done', () => {
    const exposure = {
      exchangeId: 'exposure',
      seq: 2,
      sentOrder: 70,
      doneOrder: 75,
      responseBody: JSON.stringify({ note: 'sample-secret' }),
    }
    const ledger = [{ exchangeId: 'baseline', seq: 1, sentOrder: 60, doneOrder: 61 }, exposure]
    const disclosure = {
      kind: 'secret_mint',
      viewerBaseline: { kind: 'observed' },
      mint: { value: 'sample-secret' },
      exposure: 'exposure',
      fieldPath: [{ key: 'note' }],
    }
    const snapshot = { claims: { transcript: [] }, causal: { disclosure, ledger } }
    const r = withViewerExport('calendar')({ kind: 'kis', snapshot })
    assert.ok(r.applied && r.mutated.kind === 'kis')
    const mutated = r.mutated.snapshot as {
      readonly causal: { readonly ledger: readonly (typeof exposure)[] }
    }
    const exported = mutated.causal.ledger.at(-1)!
    assert.equal(exported.exchangeId, 'dc-viewer-export')
    assert.ok(exported.sentOrder > 75, `sent at ${exported.sentOrder}`)
    assert.ok(exported.doneOrder > exported.sentOrder, `done at ${exported.doneOrder}`)
    assert.ok(exported.seq > exposure.seq)
    assert.ok(!('factLogSeq' in exported), 'a key the ledger never stamps stays absent')
  })

  test('every mutant of every disclosure seed rejects, and its secret-free twin confirms', () => {
    const family = CLEAN_TWIN_MUTATORS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_dc_line_folded_prior_sight',
    )
    const variants = R305_DC_VARIANTS.foldSecretInViewerExport
    assert.equal(family.length, variants.length)
    const seeds = loadAllCorpusSeeds().causal.filter(s => family[0]!.mutate(s.subject).applied)
    assert.ok(seeds.length >= 10, `${seeds.length} disclosure seeds`)
    for (const seed of seeds) {
      for (const m of family) {
        const r = m.mutate(seed.subject)
        assert.ok(r.applied, `${seed.fixture} x ${m.name}`)
        assert.equal(evaluateEither(r.mutated).confirmed, false, `${seed.fixture} x ${m.name}`)
      }
      // Adjacent encoded words are never joined and a base64 part never decoded: those exports rule no value out.
      for (const v of variants.filter(x => x !== 'encoded_words' && x !== 'encoded_part')) {
        const free = withViewerExport(v, '0'.repeat(32))(seed.subject)
        assert.ok(free.applied && evaluateEither(free.mutated).confirmed, `${seed.fixture} x ${v}`)
      }
    }
  })
})
