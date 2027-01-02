/**
 * Harmless stories of the retired expression rule, told to the rule a scan uses today (`compute_expr`).
 * `harmless` behaves as the story says and never confirms; `bug` is the same
 * app with the real bug, and the same kind of script confirms it. Real 127.0.0.1 apps and proof scripts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { proveStory, type StoryApp } from './helpers/harmless-story-app.ts'

const product = (a = '0', b = '0'): string => String(BigInt(a) * BigInt(b))

describe('stories told to compute_expr', () => {
  const round = {
    oracle: 'compute_expr',
    script: `
      const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
      const preview = text => kovo.user('member').fetch('/notes', { method: 'POST', json: { text } })
      await kovo.control(() => preview(m.benign))
      await kovo.probe(() => preview(m.expr))
    `,
  }
  const escape = (text: string) => text.replace(/[{}]/g, c => `&#${c.charCodeAt(0)};`)

  test('harmless: a math helper prints the product beside the text (r305-p2-2d4a1-prereq-algebraic-eval-v2-acce40d792d0-fp)', async t => {
    const helper: StoryApp = ({ text = '' }) => {
      const sum = /(\d+)\*(\d+)/.exec(text)
      return `<p>${escape(text)}${sum ? ` = ${product(sum[1], sum[2])}` : ''}</p>`
    }
    const out = await proveStory(t, helper, round)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
  test('bug: the note is rendered as a template', async t => {
    const render: StoryApp = ({ text = '' }) =>
      `<p>${escape(text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_, a: string, b: string) => product(a, b)))}</p>`
    const out = await proveStory(t, render, round)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
