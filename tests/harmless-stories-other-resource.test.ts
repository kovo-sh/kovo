/**
 * Harmless stories of retired role rules, told to the rule a scan uses today (`resource_scoped_rbac`): a colleague edits
 * a seat she was refused before. Real 127.0.0.1 app and proof script (`helpers/harmless-seats-app.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { accountOf, proveSeatEdit } from './helpers/harmless-seats-app.ts'

/** Bob names an editor in a form upload whose JSON part spells the account id as `editor` does. */
const upload = (editor: string): string => `
  const form = new FormData()
  const part = '{"seat":"' + seat.split('/').pop() + '","editor":"${editor}"}'
  form.append('operations', new Blob([part], { type: 'application/json' }))
  await kovo.user('bob').fetch('/api/bulk', { method: 'POST', body: form })`

describe('stories told to resource_scoped_rbac', () => {
  const alice = accountOf('alice')
  for (const [from, story, editor] of [
    ['r305-bh60-multipart-json-part-epoch-fp', 'names her in the JSON part of a form', alice],
    [
      'r305-bh60-escaped-handle-json-part-epoch-fp',
      'the same, one letter of her id escaped',
      alice.replace('_', '\\\\u005f'),
    ],
  ] as const)
    test(`harmless: the owner let her edit, and ${story} (${from})`, async t => {
      const out = await proveSeatEdit(t, 'named_editors', { grant: upload(editor) })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'origin_not_quiesced')
    })
  test('bug: anybody who set up a seat may edit every seat', async t => {
    const out = await proveSeatEdit(t, 'anybody')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
