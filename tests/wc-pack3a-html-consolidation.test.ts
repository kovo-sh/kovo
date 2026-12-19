/**
 * Pack 3a HTML consolidation pins (pure, `<1s`): every kernel / core HTML reader projects the ONE canonical WHATWG
 * tokenizer (`core/http/html-dom-codec.ts`) and decodes character references through the ONE canonical decoder
 * (`core/http/html-char-refs.ts`).
 *   - a quoted `>` inside an attribute value never ends the tag early (response leaves, attribute plane, markup scanner);
 *   - `&copy;` and the full WHATWG named / numeric table decode identically at every collapsed site;
 *   - the tokenizer folds ASCII only (U+212A KELVIN SIGN never becomes `k`);
 *   - HTML stays out of the wire-leaf sniff order: markup bodies yield no body leaves (clean twin, 0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decodeHtmlCharRefs } from '../src/server/core/http/html-char-refs.ts'
import { htmlDomTokens } from '../src/server/core/http/html-dom-codec.ts'
import { htmlTableRecords } from '../src/server/core/http/html-table-codec.ts'
import { decodeHtmlWireCharRefs } from '../src/server/core/http/html-wire-codec.ts'
import { hasNonceInExecutableMarkupContext } from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import { canaryReadbackDelta } from '../src/server/kernel/oracles/protocol-state-readback.ts'
import { decodeHtmlAttrPlane } from '../src/server/kernel/support/html-attr-planes.ts'
import { responseLeaves } from '../src/server/kernel/support/response-leaves.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'

const markup = (body: string): ReadonlyMap<string, string> => {
  const r = responseLeaves({ body, json: undefined }, 'exact')
  assert.equal(r.kind, 'markup', body)
  return r.kind === 'markup' ? r.leaves : new Map()
}

describe('quoted `>` inside an attribute value', () => {
  it('response leaves keep the value whole and the text node clean', () => {
    const leaves = markup('<a title="x>y" href="/r/1">record-1234</a>')
    assert.equal(leaves.get('/a[0]@title'), 'x>y')
    assert.equal(leaves.get('/a[0]@href'), '/r/1')
    assert.equal(leaves.get('/a[0]/~text[0]'), 'record-1234')
    assert.ok(
      ![...leaves.values()].some(v => v.includes('y"')),
      'no attribute tail leaks into text',
    )
  })

  it('a tail the tokenizer discards (EOF inside a tag) stays visible as opaque content, never as a text leaf', () => {
    const leaves = markup('<p>open</p><a href="x>secret-tail')
    assert.equal(leaves.get('/p[0]/~text[0]'), 'open')
    assert.ok(![...leaves].some(([k, v]) => k.includes('~text') && v.includes('secret-tail')))
    assert.ok(
      [...leaves.values()].some(v => v.includes('secret-tail')),
      'the tail is still response content',
    )
  })

  it('the attribute plane reads the whole value; markup inside raw-text bodies never yields attributes', () => {
    assert.deepEqual(
      decodeHtmlAttrPlane('<a title="x>y" href="/r/1">x</a><script>"<a href=/r/2>"</script>'),
      {
        kind: 'decoded',
        attrs: [
          { tag: 'a', name: 'title', value: 'x>y' },
          { tag: 'a', name: 'href', value: '/r/1' },
        ],
      },
    )
  })

  it('the markup execution scanner reads handlers past a quoted `>`', () => {
    const nonce = 'kovoNonce7f3a9c21'
    assert.equal(
      hasNonceInExecutableMarkupContext(`<div title="a>b" onclick="${nonce}()">x</div>`, nonce),
      true,
    )
    assert.equal(
      hasNonceInExecutableMarkupContext(`<div title="a>b onclick=${nonce}()">x</div>`, nonce),
      false,
    )
  })
})

describe('one canonical character-reference decoder', () => {
  it('`&copy;` decodes (never stripped to an empty string) in response leaves', () => {
    assert.equal(
      markup('<p>&copy; 2026 Example&#x2122;</p>').get('/p[0]/~text[0]'),
      '\u00a9 2026 Example\u2122',
    )
    assert.equal(markup('<input value="a&amp;b&copy;">').get('/input[0]@value'), 'a&b\u00a9')
  })

  it('the core wire codec and table cells decode like a browser attribute value', () => {
    assert.equal(decodeHtmlWireCharRefs('&copy;&#169;&#xA9;&lt;'), '\u00a9\u00a9\u00a9<')
    assert.equal(decodeHtmlWireCharRefs('&copy;'), decodeHtmlCharRefs('&copy;', 'attribute'))
    const table = '<table><tr><th>owner</th><td>A &copy; B</td></tr></table>'
    assert.deepEqual(htmlTableRecords(table), [{ owner: 'A \u00a9 B' }])
  })

  it('readback canary decoding is one browser pass: referenced spellings are preexisting, double-encoded ones are not', () => {
    const canary = 'kovo_canary_42'
    const after = { text: `<ul><li>${canary}</li></ul>`, json: undefined, isHtml: true }
    for (const spelled of [
      'kovo&lowbar;canary&UnderBar;42',
      '&#0000107;ovo_canary_42',
      '&#x6b;ovo&#95canary_42',
    ]) {
      const before = { text: `<ul><li>${spelled}</li></ul>`, json: undefined, isHtml: true }
      assert.equal(canaryReadbackDelta(before, after, canary), 'canary_preexisting', spelled)
    }
    // A browser renders these literally (no second pass, no case-folded name), so they never carry the canary.
    for (const spelled of ['&amp;#107;ovo_canary_42', 'kovo&LOWBAR;canary_42']) {
      const before = { text: `<ul><li>${spelled}</li></ul>`, json: undefined, isHtml: true }
      assert.deepEqual(canaryReadbackDelta(before, after, canary), ['html_text_node@8'], spelled)
    }
    const clean = { text: '<ul><li>other</li></ul>', json: undefined, isHtml: true }
    assert.deepEqual(canaryReadbackDelta(clean, after, canary), ['html_text_node@8'])
  })
})

describe('canonical tokenizer', () => {
  it('folds ASCII only: U+212A KELVIN SIGN stays in a tag / attribute name', () => {
    const [tag] = htmlDomTokens('<div onclic\u212A="x" ONCLICK="y">').tokens
    assert.equal(tag?.kind, 'startTag')
    if (tag?.kind !== 'startTag') return
    assert.deepEqual(
      tag.attributes.map(a => a.name),
      ['onclic\u212A', 'onclick'],
    )
  })

  it('flags a repeated attribute and reports raw-text termination / self-closing / body offset', () => {
    const { tokens } = htmlDomTokens('<meta a=1 a=2><svg><script/>x</script><title>t')
    const meta = tokens[0]
    assert.ok(meta?.kind === 'startTag' && meta.repeatedAttribute)
    const script = tokens.find(t => t.kind === 'rawText' && t.name === 'script')
    assert.ok(
      script?.kind === 'rawText' && script.selfClosing && script.terminated && script.text === 'x',
    )
    assert.equal(script.textStart, '<meta a=1 a=2><svg><script/>'.length)
    const title = tokens.find(t => t.kind === 'rawText' && t.name === 'title')
    assert.ok(title?.kind === 'rawText' && !title.terminated)
  })
})

describe('HTML stays out of the wire-leaf sniff order (clean twin, 0 FP)', () => {
  it('markup bodies decode as opaque with zero body leaves, declared or sniffed', () => {
    const bodies = [
      '<p>name=alice&id=1234</p>',
      '<!doctype html><a href="/x?owner=alice&id=1234">x</a>',
      '<form><input name=owner value=alice-1234></form>',
    ]
    for (const body of bodies)
      for (const contentType of ['text/html; charset=utf-8', '']) {
        const set = extractWireLeafSet({ body, contentType })
        assert.equal(set.bodyFormat, 'opaque', `${contentType} ${body}`)
        assert.deepEqual(set.leaves, [], `${contentType} ${body}`)
      }
  })
})
