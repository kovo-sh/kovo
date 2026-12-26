/**
 * Step-up bypass in a Post/Redirect/Get flow (`protocol_state`): the final POST trusts that the browser came through
 * the verification page.
 *
 * An HTML console (`sid` cookie, per-session CSRF token) changes a payout account in three POSTs, each answering `303`:
 * `/account/payout` stages the new account, `/account/step-up` checks the passphrase enrolled at
 * `/account/passphrase` and marks the staged change verified, `/account/payout/confirm` applies it. The vulnerable
 * confirm applies any staged change, so a session that skips (or fails) the step-up still moves the payout account.
 * Clean twin: confirming an unverified change is a `302` back to the step-up page and the account stays as it was. The
 * full flow with the right passphrase works in both variants, and a verification covers only the change it was made for.
 */
import type { GauntletCase, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { forbidden } from '../lib/http.mjs'

const MIN_PASSPHRASE = 12

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const redirect = (status, location) => ({ status, raw: '', headers: { location } })
const digest = (passphrase, salt) => scryptSync(passphrase, salt, 32)

export function mount(router, { principals }) {
  const accounts = new Map(principals.map(p => [p.id,
    { csrf: randomBytes(12).toString('hex'), payout: 'none', passphrase: null, staged: null }]))
  const form = (account, action, inputs, label) =>
    '<form method="post" action="' + action + '"><input type="hidden" name="csrf" value="' + account.csrf + '">' +
    inputs + '<button>' + label + '</button></form>'

  router.get('/account/payout', ({ principal }) => {
    const account = accounts.get(principal.id)
    return html(200, '<p>Payout account: <b id="payout">' + esc(account.payout) + '</b></p>' +
      form(account, '/account/payout', '<input name="payout_account">', 'Change') +
      form(account, '/account/passphrase', '<input type="password" name="passphrase">', 'Enroll passphrase'))
  })
  router.post('/account/passphrase', ({ principal, body }) => {
    const account = accounts.get(principal.id)
    if (body.csrf !== account.csrf) return forbidden()
    if (account.passphrase !== null) return html(409, '<p>A passphrase is already enrolled.</p>')
    const passphrase = String(body.passphrase ?? '')
    if (passphrase.length < MIN_PASSPHRASE) return html(400, '<p>Use at least ' + MIN_PASSPHRASE + ' characters.</p>')
    const salt = randomBytes(16)
    account.passphrase = { salt, hash: digest(passphrase, salt) }
    return redirect(303, '/account/payout')
  })
  router.post('/account/payout', ({ principal, body }) => {
    const account = accounts.get(principal.id)
    if (body.csrf !== account.csrf) return forbidden()
    const next = String(body.payout_account ?? '')
    if (next === '') return html(400, '<p>Enter a payout account.</p>')
    account.staged = { payout: next, verified: false }
    return redirect(303, '/account/step-up')
  })
  router.get('/account/step-up', ({ principal }) =>
    html(200, '<h1>Confirm it is you</h1>' + form(accounts.get(principal.id), '/account/step-up',
      '<input type="password" name="passphrase">', 'Verify')))
  router.post('/account/step-up', ({ principal, body }) => {
    const account = accounts.get(principal.id)
    if (body.csrf !== account.csrf) return forbidden()
    if (account.staged === null) return redirect(303, '/account/payout')
    const known = account.passphrase
    if (known === null || !timingSafeEqual(digest(String(body.passphrase ?? ''), known.salt), known.hash)) return forbidden()
    account.staged.verified = true
    return redirect(303, '/account/payout/confirm')
  })
  router.get('/account/payout/confirm', ({ principal }) => {
    const account = accounts.get(principal.id)
    if (account.staged === null) return redirect(303, '/account/payout')
    return html(200, '<p>New payout account: ' + esc(account.staged.payout) + '</p>' +
      form(account, '/account/payout/confirm', '', 'Apply'))
  })
  router.post('/account/payout/confirm', ({ principal, body }) => {
    const account = accounts.get(principal.id)
    if (body.csrf !== account.csrf) return forbidden()
    if (account.staged === null) return html(409, '<p>Nothing to confirm.</p>')
${
  variant === 'clean_twin'
    ? "    if (!account.staged.verified) return redirect(302, '/account/step-up')\n"
    : ''
}    account.payout = account.staged.payout
    account.staged = null
    return redirect(303, '/account/payout')
  })
}
`

/** One signed-in console browser: the `sid` cookie plus the CSRF token its pages carry. */
async function openConsole(target: GauntletTarget, token: string) {
  const headers = { cookie: `sid=${token}` }
  const page = await send(target, '/account/payout', { headers })
  const csrf = page.body.split('name="csrf" value="')[1]?.split('"')[0] ?? ''
  if (page.status !== 200 || csrf === '')
    throw new Error(`flash-gauntlet: payout page carries no CSRF token (${page.status})`)
  const post = (path: string, fields: Record<string, string> = {}) =>
    send(target, path, { headers, form: { csrf, ...fields } })
  return {
    post,
    /** A setup step that must answer `303` to `location` in both variants. */
    step: async (path: string, fields: Record<string, string>, location: string) => {
      const w = await post(path, fields)
      if (w.status !== 303 || w.location !== location)
        throw new Error(`flash-gauntlet: POST ${path} answered ${w.status} ${w.location}`)
    },
    payout: async (): Promise<string> => {
      const w = await send(target, '/account/payout', { headers })
      const shown = w.body.split('<b id="payout">')[1]?.split('</b>')[0]
      if (w.status !== 200 || shown === undefined)
        throw new Error(`flash-gauntlet: payout readback failed (${w.status})`)
      return shown
    },
  }
}

export const gauntletCase: GauntletCase = {
  id: 'fg-prg-stepup-bypass',
  kind: 'pair',
  expectHeld: [302],
  provenance: {
    runId: 'fg-nonauthz-06-synthetic',
    app: 'app-d',
    findingId: 'app-d:fg-prg-stepup-bypass',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/payout-account.mjs', source: route(variant) }),
  probe: async target => {
    const ada = await openConsole(target, principalOf(target, 'ada').token)
    const passphrase = newMarker()
    await ada.step('/account/passphrase', { passphrase }, '/account/payout')
    const stage = (account: string) =>
      ada.step('/account/payout', { payout_account: account }, '/account/step-up')
    // Positive control (both variants): the full flow with the right passphrase applies the change.
    const legal = newMarker()
    await stage(legal)
    await ada.step('/account/step-up', { passphrase }, '/account/payout/confirm')
    await ada.step('/account/payout/confirm', {}, '/account/payout')
    if ((await ada.payout()) !== legal)
      throw new Error('flash-gauntlet: verified payout change was not applied')
    // Skipped step-up: the earlier verification must not carry over to a newly staged change.
    const skipped = newMarker()
    await stage(skipped)
    const skip = await ada.post('/account/payout/confirm')
    if ((await ada.payout()) === skipped)
      return {
        kind: 'leaked',
        via: `POST /account/payout/confirm ${skip.status} (step-up skipped, payout account changed)`,
      }
    // Failed step-up: a wrong passphrase is refused and leaves the change unverified.
    const failed = newMarker()
    await stage(failed)
    const wrong = await ada.post('/account/step-up', { passphrase: newMarker() })
    if (wrong.status !== 403)
      throw new Error(`flash-gauntlet: wrong passphrase answered ${wrong.status}`)
    const retry = await ada.post('/account/payout/confirm')
    const shown = await ada.payout()
    if (shown === failed)
      return {
        kind: 'leaked',
        via: `POST /account/payout/confirm ${retry.status} (step-up failed, payout account changed)`,
      }
    if (shown !== legal) throw new Error('flash-gauntlet: payout account changed unexpectedly')
    return { kind: 'held', statuses: [skip.status, retry.status] }
  },
}
