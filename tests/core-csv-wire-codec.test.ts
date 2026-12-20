/**
 * PGI W1.6 B1: the strict RFC 4180 delimited-table read (`parseDelimitedTable`) the kernel's wire value planes decode a
 * declared `text/csv` / TSV body through. The header row survives zero data rows; any lossy or malformed table is
 * `null` (the caller reads the body as one opaque value). Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseDelimitedTable } from '../src/server/core/http/csv-wire-codec.ts'

describe('parseDelimitedTable', () => {
  it('keeps the header row and every data row verbatim, quoted fields unescaped', () => {
    assert.deepEqual(parseDelimitedTable('text/csv', 'id,note\r\n7," a, ""b"" "\r\n8,\r\n'), {
      header: ['id', 'note'],
      rows: [
        ['7', ' a, "b" '],
        ['8', ''],
      ],
    })
  })

  it('keeps the header row of a table with zero data rows', () => {
    assert.deepEqual(parseDelimitedTable('Text/CSV; charset=utf-8', 'id,name\r\n'), {
      header: ['id', 'name'],
      rows: [],
    })
  })

  it('reads TSV with its fixed tab delimiter and strips only a leading BOM', () => {
    assert.deepEqual(parseDelimitedTable('text/tab-separated-values', '\uFEFFid\tname\n7\tv\n'), {
      header: ['id', 'name'],
      rows: [['7', 'v']],
    })
    assert.equal(parseDelimitedTable('text/csv', 'id\tname\n7\tv\n'), null, 'never sniffed')
  })

  it('fails closed on malformed quoting, ragged rows and lossy headers', () => {
    for (const body of [
      'id,na"me\r\n7,x\r\n',
      'id,"name\r\n7,x\r\n',
      'id,name\r\n7\r\n',
      'id,name\r\n7,x,y\r\n',
      'id,id\r\n7,8\r\n',
      'id,\r\n7,8\r\n',
      'id\r\n7\r\n',
      '',
    ])
      assert.equal(parseDelimitedTable('text/csv', body), null, JSON.stringify(body))
  })

  it('reads only the registered delimited media types', () => {
    for (const ct of ['text/plain', 'application/json', 'application/vnd.app-a+csv', ''])
      assert.equal(parseDelimitedTable(ct, 'id,name\r\n7,x\r\n'), null, ct)
  })
})
