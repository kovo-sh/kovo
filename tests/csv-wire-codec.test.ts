/**
 * The ONE RFC-4180 parser (`parseRfc4180`) behind both the host `responseJson` projection (`decodeCsvWireBody`, via
 * `parseStructuredProveResponse`) and the kernel structured-text export parse: only `text/csv` / TSV decode (fixed
 * delimiter), header-keyed rows keep their field bytes, and every lossy or malformed shape fails closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decodeCsvWireBody, parseRfc4180 } from '../src/server/core/http/csv-wire-codec.ts'
import { parseStructuredTextExport } from '../src/server/kernel/support/structured-text-parse.ts'
import { parseStructuredProveResponse } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const CSV = { 'content-type': 'text/csv; charset=utf-8' }

describe('csv wire codec', () => {
  it('projects a text/csv body into header-keyed row records (field bytes verbatim)', () => {
    const body = 'id,body,note\r\n1001,kovo_tc_x," a, ""quoted"" note "\r\n1002,other,\r\n'
    assert.deepEqual(decodeCsvWireBody(CSV, body), [
      { id: '1001', body: 'kovo_tc_x', note: ' a, "quoted" note ' },
      { id: '1002', body: 'other', note: '' },
    ])
    assert.deepEqual(parseStructuredProveResponse(body, CSV), decodeCsvWireBody(CSV, body))
  })

  it('uses the media type fixed delimiter, never a sniffed one', () => {
    const tsv = { 'content-type': 'text/tab-separated-values' }
    assert.deepEqual(decodeCsvWireBody(tsv, 'id\tbody\n7\tv\n'), [{ id: '7', body: 'v' }])
    assert.equal(
      decodeCsvWireBody(CSV, 'id\tbody\n7\tv\n'),
      null,
      'one column under the comma delimiter',
    )
  })

  it('fails closed on other media types, lossy keys, ragged rows and malformed quoting', () => {
    const body = 'id,body\n1,a\n'
    assert.equal(decodeCsvWireBody({ 'content-type': 'text/plain' }, body), null)
    assert.equal(decodeCsvWireBody({ 'content-type': 'text/html' }, body), null)
    assert.equal(decodeCsvWireBody({}, body), null)
    assert.equal(decodeCsvWireBody(CSV, 'id,id\n1,2\n'), null, 'duplicate column name')
    assert.equal(decodeCsvWireBody(CSV, 'id,\n1,2\n'), null, 'empty column name')
    assert.equal(decodeCsvWireBody(CSV, 'id,body\n1,a,b\n'), null, 'ragged row')
    assert.equal(decodeCsvWireBody(CSV, 'id,body\n1,a"b\n'), null, 'quote inside an unquoted field')
    assert.equal(decodeCsvWireBody(CSV, 'id,body\n1,"open\n'), null, 'unterminated quote')
    assert.equal(decodeCsvWireBody(CSV, 42), null)
  })

  it('is the same parser the kernel structured-text export reads', () => {
    const body = 'id,body\r\n1001,"x,y"\r\n'
    assert.deepEqual(parseRfc4180(body, ','), [
      ['id', 'body'],
      ['1001', 'x,y'],
    ])
    assert.deepEqual(parseStructuredTextExport(body)?.records, [
      [
        ['id', '1001'],
        ['body', 'x,y'],
      ],
    ])
  })
})
