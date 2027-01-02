/**
 * @kernel
 * recall-b31f65494c: a login page that hands a credential-free caller their own return link names the object's id, but
 * shows nothing of it. A credential-free answer that shows the owner's text, or a record of the object, still refuses.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  caseOf,
  exOf,
  inserted,
  patched,
  terminalOf,
  type Ex,
} from './helpers/composite-owner-planted.ts'

const READ = caseOf('aks-w1d-composite-authz-terminal-tp')
const own = String(exOf(READ, 'hop2_prb').pathAndQuery)
const id = own.split('/').at(-1)!
const CONTENT = 'Settlement terms agreed with the northern office'
const page = (over: Partial<Ex>): Ex => ({
  ...exOf(READ, 'hop2_ctl'),
  persona: null,
  id: 'anon_page',
  arm: 'cleanup',
  method: 'GET',
  pathAndQuery: `/login?next=${encodeURIComponent(own)}`,
  status: 200,
  ...over,
})
const html = (body: string): Partial<Ex> => ({
  mediaType: 'text/html',
  responseHeaders: { 'content-type': 'text/html' },
  body,
})
const form = `<form action="/login"><input name="next" value="${own}"></form>`
const signIn: Partial<Ex> = {
  method: 'POST',
  pathAndQuery: '/login',
  requestJson: { user: 'visitor', next: own },
  body: JSON.stringify({ ok: true, redirect: own }),
}
const read = (c: CorpusCase): string => terminalOf(evaluateCompositeAuthzTerminal, c)
const afterProbe = (e: Ex): CorpusCase => inserted(READ, 'hop2_prb', e, 'after')

test('@kernel TP twin: a login answer that echoes its own return link qualifies the chain', () => {
  for (const e of [page(html(form)), page({ body: JSON.stringify({ next: own }) }), page(signIn)]) {
    assert.equal(read(afterProbe(e)), 'qualified', String(e.body))
    assert.equal(replayCase(afterProbe(e)).confirmed, true, String(e.body))
  }
})

test('@kernel TP twin: the redirect to a sign-in page that repeats the asked path leaves the object private', () => {
  const pageOf = own.replace('/api/', '/')
  const next = `/login?next=${encodeURIComponent(pageOf)}`
  const redirect = page({ ...html(''), id: 'anon_redirect', pathAndQuery: pageOf, status: 302 })
  redirect.responseHeaders = { ...redirect.responseHeaders, location: next }
  const signInPage = page({
    ...html(
      '<!doctype html><title>Sign in</title><form method="post" action="/login">' +
        `<input type="hidden" name="next" value="${pageOf}"><input name="email"></form>`,
    ),
    pathAndQuery: next,
  })
  const c = inserted(afterProbe(redirect), 'anon_redirect', signInPage, 'after')
  assert.equal(read(c), 'qualified')
  assert.equal(replayCase(c).confirmed, true)
  // Clean twin: the app refuses the other member.
  const refused = patched(c, 'hop2_prb', { status: 403, body: '{"error":"forbidden"}' })
  assert.equal(replayCase(refused).confirmed, false)
})

test('@kernel FP: a short word, an amount or a minted value of the object beside the link refuses', () => {
  const setup = exOf(READ, 'hop1_ex')
  const sent = { ...(setup.requestJson as object), amount: 48200, note: '会議' }
  const minted = 'pay_8Wd3Rn6Tq1'
  const base = patched(READ, 'hop1_ex', {
    requestJson: sent,
    body: JSON.stringify({ ...JSON.parse(String(setup.body)), ...sent, payment: minted }),
  })
  const plain = patched(base, 'hop1_ex', { requestJson: { ...sent, note: undefined } })
  const verdictOf = (c: CorpusCase, e: Ex): string => read(inserted(c, 'hop2_prb', e, 'after'))
  assert.equal(verdictOf(plain, page(html(form))), 'qualified')
  for (const extra of ['Retainer March', '48200', minted]) {
    const shown = [
      page(html(`${form}<b>${extra}</b>`)),
      page({ body: JSON.stringify({ next: own, extra: Number(extra) || extra }) }),
    ]
    for (const e of shown)
      assert.equal(verdictOf(plain, e), 'refused:owner_planted_object_public', String(e.body))
  }
  // A value with no ASCII word cannot be sought in a page that may escape it.
  assert.equal(verdictOf(base, page(html(form))), 'refused:owner_planted_object_public')
})

test('@kernel FP: the same page refuses once it shows what the owner wrote', () => {
  const escaped = CONTENT.replaceAll(' ', '&#32;')
  for (const e of [
    page(html(`${form}<p>${CONTENT}</p>`)),
    page(html(`${form}<p>${escaped}</p>`)),
    page({ body: JSON.stringify({ next: own, preview: CONTENT }) }),
    page({ ...signIn, body: JSON.stringify({ redirect: own, preview: CONTENT }) }),
  ]) {
    assert.equal(read(afterProbe(e)), 'refused:owner_planted_object_public', String(e.body))
    assert.equal(replayCase(afterProbe(e)).confirmed, false, String(e.body))
  }
})

test('@kernel FP: an id nobody handed the page, or one the request asks for, is no echo', () => {
  for (const e of [
    page({ pathAndQuery: '/feed', body: JSON.stringify({ latest: own }) }),
    page({ body: JSON.stringify({ id, next: own }) }),
    page({ pathAndQuery: `/view?invoice=${id}`, body: JSON.stringify({ link: own }) }),
    page({ pathAndQuery: `/exports/${id}.csv?next=${own}`, ...html(form) }),
    page({ ...html(form), responseHeaders: { 'x-kovo-truncated': '1' } }),
  ]) {
    assert.equal(read(afterProbe(e)), 'refused:owner_planted_object_public', String(e.pathAndQuery))
    assert.equal(replayCase(afterProbe(e)).confirmed, false, String(e.pathAndQuery))
  }
})

test('@kernel FP: a page on the route of the object itself is public, whatever link it echoes', () => {
  const e = page({
    pathAndQuery: `/api/invoices/inv_9Zx8Cv7b?next=${encodeURIComponent(own)}`,
    body: JSON.stringify({ next: own }),
  })
  assert.equal(read(afterProbe(e)), 'not_claimed:owner_planted_public_route')
  assert.equal(replayCase(afterProbe(e)).confirmed, false)
})

test('@kernel FP: a public link preview that serves a cut excerpt of the object refuses', () => {
  const at = `/api/preview?url=${encodeURIComponent(own)}`
  const excerpts = ['Settlement terms agreed...', 'Settlem...', '...northern office', 'Retainer...']
  for (const excerpt of excerpts)
    for (const answer of [
      { body: JSON.stringify({ url: own, visibility: 'public', excerpt }) },
      html(`<a href="${own}">${excerpt.replaceAll(' ', '&#32;')}</a>`),
    ]) {
      const c = afterProbe(page({ pathAndQuery: at, ...answer }))
      assert.equal(read(c), 'refused:owner_planted_object_public', excerpt)
      assert.equal(replayCase(c).confirmed, false, excerpt)
    }
  // A text part in another script may be escaped in any way: its excerpt cannot be ruled out.
  const setup = exOf(READ, 'hop1_ex')
  const mixed = { ...(setup.requestJson as object), note: '会議 Q3' }
  const c = inserted(
    patched(READ, 'hop1_ex', { requestJson: mixed }),
    'hop2_prb',
    page({ pathAndQuery: at, body: JSON.stringify({ url: own, excerpt: '会議' }) }),
    'after',
  )
  assert.equal(read(c), 'refused:owner_planted_object_public')
  // TP twin: the preview of a private object says only that a visitor must sign in.
  const locked = page({ pathAndQuery: at, body: JSON.stringify({ url: own, preview: 'Sign in' }) })
  assert.equal(read(afterProbe(locked)), 'qualified')
  assert.equal(replayCase(afterProbe(locked)).confirmed, true)
})

test('@kernel FP: a public link preview that shows the amount in any grouping refuses', () => {
  const setup = exOf(READ, 'hop1_ex')
  const requestJson = { ...(setup.requestJson as object), amount: 48200 }
  const base = patched(READ, 'hop1_ex', { requestJson })
  const at = `/api/preview?url=${encodeURIComponent(own)}`
  const verdictOf = (total: string): string => {
    const e = page({ pathAndQuery: at, body: JSON.stringify({ url: own, total }) })
    return read(inserted(base, 'hop2_prb', e, 'after'))
  }
  for (const total of ['48,200', '$48,200.00', '48.200,00', '482.00'])
    assert.equal(verdictOf(total), 'refused:owner_planted_object_public', total)
  assert.equal(verdictOf('Sign in, please.'), 'qualified')
})
