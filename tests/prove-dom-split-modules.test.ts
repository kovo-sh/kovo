/**
 * Direct tests of the two pure halves behind the proof scripts' read-only DOM: the host parse (`prove-dom-parser.ts`) and
 * the HTML form semantics (`prove-dom-form.ts`). The realm shims over them are covered through the sandbox globals in
 * `prove-form-carriers-fidelity.test.ts` and `prove-actor-and-w3c-dom.test.ts`.
 */
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

import {
  buildDocFormIndex,
  buttonTypeOf,
  collapse,
  controlValueOf,
  formElementsOf,
  formEntryListOf,
  formOwnerOfElement,
  inputTypeOf,
  isCheckedControl,
  isDisabled,
  optionSelected,
  optionsOf,
} from '../src/server/verify/coding-prove/prove-dom-form.ts'
import {
  createProveDocument,
  isDOMParserSupportedType,
  type LdDocument,
  type LdElement,
} from '../src/server/verify/coding-prove/prove-dom-parser.ts'

const LINKEDOM_MISSING = (() => {
  try {
    createRequire(import.meta.url).resolve('linkedom')
    return false
  } catch {
    return 'linkedom is not installed in node_modules (run npm ci)'
  }
})()

const html = (text: string): LdDocument => createProveDocument(text, 'text/html')
const at = (doc: LdDocument, sel: string): LdElement => {
  const el = doc.querySelector(sel)
  assert.ok(el, `no element matches ${sel}`)
  return el
}
const all = (doc: LdDocument, sel: string): LdElement[] => Array.from(doc.querySelectorAll(sel))
const names = (els: readonly LdElement[]) => els.map(e => e.getAttribute('name'))

it('isDOMParserSupportedType accepts exactly the WebIDL enum', () => {
  for (const type of [
    'text/html',
    'text/xml',
    'application/xml',
    'application/xhtml+xml',
    'image/svg+xml',
  ])
    assert.equal(isDOMParserSupportedType(type), true, type)
  for (const type of ['', 'TEXT/HTML', 'text/plain', 'text/html; charset=utf-8'])
    assert.equal(isDOMParserSupportedType(type), false, type)
})

it('collapse strips and collapses ASCII whitespace only', () => {
  assert.equal(collapse(' \t a \n\f\r b  c '), 'a b  c')
  assert.equal(collapse(' \n '), '')
})

describe('prove DOM parser and form semantics', { skip: LINKEDOM_MISSING }, () => {
  it('createProveDocument gives an HTML fragment its html / head / body and leaves XML as parsed', () => {
    const fragment = html('<p>one</p><p>two</p>')
    assert.equal(fragment.documentElement?.localName, 'html')
    assert.equal(fragment.body?.textContent, 'onetwo')
    assert.equal(html('<html><body><i>x</i></body></html>').body?.innerHTML, '<i>x</i>')
    assert.equal(createProveDocument('<a><b/></a>', 'text/xml').documentElement?.localName, 'a')
  })

  it('input and button type states fall back to text and submit', () => {
    const doc = html(
      '<input type="HIDDEN"><input type="nope"><input><button></button><button type="Reset"></button>' +
        '<button type="button"></button><button type="nope"></button>',
    )
    assert.deepEqual(all(doc, 'input').map(inputTypeOf), ['hidden', 'text', 'text'])
    assert.deepEqual(all(doc, 'button').map(buttonTypeOf), ['submit', 'reset', 'button', 'submit'])
  })

  it('control values follow each input value mode and its sanitization', () => {
    const valueOf = (markup: string) =>
      controlValueOf(at(html(`<main>${markup}</main>`), 'main > *'))
    for (const [value, want] of [
      ['-1.5e+3', '-1.5e+3'],
      ['.5', '.5'],
      ['1.', ''],
      ['1e', ''],
      ['-', ''],
      ['+1', ''],
      ['1x', ''],
    ])
      assert.equal(valueOf(`<input type="number" value="${value}">`), want, `number ${value}`)
    for (const [value, want] of [
      ['#ABCDEF', '#abcdef'],
      ['#abcdeg', '#000000'],
      ['#abc', '#000000'],
      ['0abcdef', '#000000'],
    ])
      assert.equal(valueOf(`<input type="color" value="${value}">`), want, `color ${value}`)
    assert.equal(valueOf('<input value=" a\nb ">'), ' ab ')
    assert.equal(valueOf('<input type="email" value=" a\n@b ">'), 'a@b')
    assert.equal(valueOf('<input type="hidden" value=" a\nb ">'), ' a\nb ')
    assert.equal(valueOf('<input type="checkbox">'), 'on')
    assert.equal(valueOf('<input type="submit">'), '')
    assert.equal(valueOf('<input type="file" value="x">'), '')
    assert.equal(valueOf('<textarea>\n\na&amp;amp;</textarea>'), '\na&amp;')
    assert.equal(valueOf('<button value="b">label</button>'), 'b')
    assert.equal(valueOf('<select><option> a  b </option></select>'), 'a b')
    assert.equal(valueOf('<select></select>'), '')
    assert.equal(valueOf('<div value="x"></div>'), null)
  })

  it('selectedness: last selected wins, a drop-down defaults to its first enabled option, a list box to none', () => {
    const doc = html(
      '<select id="last"><option selected>1</option><option selected>2</option></select>' +
        '<select id="drop"><optgroup disabled><option>1</option></optgroup><option disabled>2</option><option>3</option></select>' +
        '<select id="box" size="2"><option>1</option></select>' +
        '<select id="many" multiple><option selected>1</option><option>2</option><option selected>3</option></select>',
    )
    const selected = (id: string) =>
      optionsOf(at(doc, `#${id}`))
        .filter(optionSelected)
        .map(o => o.textContent)
    assert.deepEqual(selected('last'), ['2'])
    assert.deepEqual(selected('drop'), ['3'])
    assert.deepEqual(selected('box'), [])
    assert.deepEqual(selected('many'), ['1', '3'])
    assert.equal(optionsOf(at(doc, '#drop')).length, 3)
  })

  it('disabled: own attribute, optgroup, or a disabled fieldset outside its first legend', () => {
    const doc = html(
      '<fieldset disabled><legend><input name="legend"></legend><legend><input name="second"></legend>' +
        '<input name="inside"></fieldset><input name="own" disabled><input name="free">' +
        '<select><optgroup disabled><option name="opt">1</option></optgroup></select>',
    )
    assert.deepEqual(names(all(doc, '[name]').filter(isDisabled)), [
      'second',
      'inside',
      'own',
      'opt',
    ])
  })

  it('the form index resolves owners, form.elements and radio groups', () => {
    const doc = html(
      '<form id="f"><input name="a"><input type="image" name="img"><select name="s"><option>1</option></select>' +
        '<input type="radio" name="r" checked><input type="radio" name="r" checked></form>' +
        '<input name="linked" form="f"><input name="lost" form="gone"><p id="p">x</p>',
    )
    const index = buildDocFormIndex(doc)
    const form = at(doc, '#f')
    assert.equal(index.firstById.get('f'), form)
    assert.deepEqual(names(formElementsOf(index, form)), ['a', 's', 'r', 'r', 'linked'])
    assert.equal(formOwnerOfElement(index, at(doc, '[name=linked]')), form)
    assert.equal(formOwnerOfElement(index, at(doc, 'option')), form)
    assert.equal(formOwnerOfElement(index, at(doc, '[name=lost]')), null)
    assert.equal(formOwnerOfElement(index, at(doc, '#p')), null)
    assert.deepEqual(
      all(doc, '[name=r]').map(r => isCheckedControl(index, r)),
      [false, true],
    )
  })

  it('the entry list holds successful controls and only the given submitter', () => {
    const doc = html(
      '<form id="f"><input type="hidden" name="_charset_" value="x"><input name="t" value="1"><input value="unnamed">' +
        '<input name="off" value="1" disabled><input type="checkbox" name="no"><input type="checkbox" name="yes" checked>' +
        '<input type="file" name="up"><datalist><span><input name="dl" value="1"></span></datalist><output name="out">1</output>' +
        '<select name="m" multiple><option selected>1</option><option selected disabled>2</option></select>' +
        '<button name="go" value="1">go</button><input type="image" name="img"><button type="reset" name="r">r</button></form>' +
        '<form id="g"><button name="other">o</button></form>',
    )
    const index = buildDocFormIndex(doc)
    const form = at(doc, '#f')
    const base = [
      ['_charset_', 'UTF-8', 'text'],
      ['t', '1', 'text'],
      ['yes', 'on', 'text'],
      ['up', '', 'file'],
      ['m', '1', 'text'],
    ]
    const entries = (sel: string | null) =>
      formEntryListOf(index, form, sel === null ? null : at(doc, sel))
    assert.deepEqual(entries(null), base)
    assert.deepEqual(entries('[name=go]'), [...base, ['go', '1', 'text']])
    assert.deepEqual(entries('[name=img]'), [
      ...base,
      ['img.x', '0', 'text'],
      ['img.y', '0', 'text'],
    ])
    for (const sel of ['[name=other]', '[name=r]', '[name=t]'])
      assert.throws(() => entries(sel), /not a submit button of this form/, sel)
  })
})
