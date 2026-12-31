// What `kovo persona test` answers: accounts with the same outcome and the same advice are one group, said once with all
// their handles, and each account's entry carries only what the next step needs (the whole account view stays in
// `kovo persona list`). Leaf module: no I/O.
import { appSaysReport } from './persona-app-says.mjs'
import { heldBackLines } from './persona-held-back.mjs'
import { unopenedPageLines } from './persona-unopened-page.mjs'
import { THIS_COMPUTER, kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {'ok' | 'inconclusive' | 'rate_limited' | 'error'} TestStatus
 * @typedef {{ text: string, command: string | null }} Fix
 * @typedef {{ message: string, fixes: Fix[] }} Said
 * @typedef {(handles: string[]) => Said} Say the message and fixes for the accounts that share them; any fact that differs
 *   between two accounts is in the words, so equal words for one handle mean one group
 * @typedef {{ message: string, fixes: Fix[] }} AccountNote what is true of one account only (it repeats another one); an empty
 *   message when there is nothing to add
 * @typedef {'yes' | 'no' | 'cannot_tell' | 'page_refused' | 'not_checked'} SignsIn what Kovo knows of the sign-in. `page_refused`: it
 *   worked, but the check page did not let the account in or is not there; `not_checked`: Kovo or the app did not let the check happen
 * @typedef {{ persona: PersonaView, status: TestStatus, signsIn: SignsIn, check: import('./persona-sign-in-check.mjs').SignInCheck, say: Say,
 *   appSays: import('./persona-app-says.mjs').AppSays | null, unopenedPage: import('./persona-unopened-page.mjs').UnopenedPage | null,
 *   note: AccountNote, rateLimit: import('./persona-sign-in-check.mjs').RateLimitWait | null, duplicateOf: string[] }} TestedPersona
 * @typedef {{ status: TestStatus, message: string, data: Record<string, unknown>, fixes: Fix[] }} TestReport
 */

/** The account(s) as the subject of a sentence. @param {string[]} handles */
export const subject = handles => (handles.length === 1 ? `Persona ${handles[0]}` : handles.join(', '))

/**
 * `kovo persona remove` takes one account, so a group's advice to remove is said once and then only names the others.
 * @param {string[]} handles @param {string} projectId @param {string} text @returns {Fix[]}
 */
export function removeEach(handles, projectId, text) {
  return handles.map((handle, i) => ({
    text: i === 0 ? text : `Do the same for ${handle}`, command: kovoCommand(['persona', 'remove', handle, '--project', projectId]),
  }))
}

/**
 * The account fields a test result names. Never the recorded sign-in state: the result itself is the newer one.
 * @param {PersonaView} p
 */
function testedPersona({ handle, id, tenantRef, privilege, roleLabel, authKind }) {
  return { handle, id, tenantRef, privilege, ...(roleLabel === '' || roleLabel === privilege ? {} : { roleLabel }), authKind }
}

/** Accounts that say the same thing, in the order they were tested. @param {TestedPersona[]} tested */
function groupsOf(tested) {
  /** @type {Map<string, TestedPersona[]>} */
  const groups = new Map()
  for (const entry of tested) {
    const key = JSON.stringify([entry.status, entry.say(['<handle>'])])
    groups.set(key, [...groups.get(key) ?? [], entry])
  }
  return [...groups.values()].map(entries => {
    const handles = entries.map(({ persona }) => persona.handle)
    return { status: entries[0].status, handles, ...entries[0].say(handles) }
  })
}

/** What the app says of the accounts that sign in. @param {TestedPersona[]} tested @param {string} projectId @param {{ platform: string }} ctx */
const appSaysOf = (tested, projectId, ctx) =>
  appSaysReport(tested.flatMap(({ persona, check, appSays, duplicateOf }) =>
    (appSays === null ? [] : [{ persona, page: `${check.method} ${check.origin}${check.path}`, ...appSays, duplicateOf }])), projectId, ctx)

/** What went wrong in sign-ins that worked. @param {TestedPersona[]} tested @param {'terminal' | 'envelope'} reader */
function besideSignIns(tested, reader) {
  const signIns = tested.map(({ persona: { handle }, check: { heldBack }, unopenedPage }) => ({ handle, heldBack, unopenedPage }))
  return [...unopenedPageLines(signIns), ...heldBackLines(signIns, reader)]
}

/**
 * @param {TestedPersona} tested @param {string} projectId @param {'terminal' | 'envelope'} reader @param {{ platform: string }} ctx
 * @returns {TestReport}
 */
function reportOne(tested, projectId, reader, ctx) {
  const { persona, status, check, say, note, duplicateOf } = tested
  const { message, fixes } = say([persona.handle])
  const app = appSaysOf([tested], projectId, ctx)
  const lines = [...app.lines.values()].map(line => ` The app says of ${line}.`)
  return {
    status, message: [message, ...besideSignIns([tested], reader).map(text => ` ${text}`), ...lines, ...app.notes.map(text => ` ${text}`), note.message].join(''),
    fixes: [...fixes, ...app.fixes, ...note.fixes],
    data: { projectId, persona: testedPersona(persona), check, duplicateOf },
  }
}

/**
 * The status of several accounts: a failure first, then a wait (naming another request signs in again, which a throttled
 * app would refuse), then a check that needs another request. @param {TestedPersona[]} tested @returns {TestStatus}
 */
const worstOf = tested =>
  /** @type {const} */ (['error', 'rate_limited', 'inconclusive']).find(status => tested.some(t => t.status === status)) ?? 'ok'

/**
 * How the first sentence says each kind, in this order. `who`: how many accounts; `one`: that is a bare 1.
 * @type {[SignsIn, (who: string, one: boolean) => string][]}
 */
const COUNTED = [
  ['yes', (who, one) => `${who} ${one ? 'signs' : 'sign'} in`],
  ['no', (who, one) => `${who} ${one ? 'does' : 'do'} not sign in`],
  ['page_refused', who => `${who} signed in, but did not pass the check`],
  ['cannot_tell', (who, one) => `Kovo cannot tell yet whether ${who} ${one ? 'signs' : 'sign'} in`],
  ['not_checked', who => `Kovo did not check ${who}`],
]

/** How many accounts sign in, as far as Kovo knows; with several kinds, whom each is about. @param {TestedPersona[]} tested */
function countOf(tested) {
  const kinds = COUNTED.flatMap(([kind, say]) => {
    const handles = tested.filter(({ signsIn }) => signsIn === kind).map(({ persona }) => persona.handle)
    return handles.length === 0 ? [] : [{ kind, say, handles }]
  })
  if (kinds.length === 1 && kinds[0].kind === 'yes') return `All ${tested.length} personas sign in.`
  const clauses = kinds.map(({ kind, say, handles }, i) => {
    const said = i === 0 ? say(`${handles.length} of ${tested.length} personas`, false) : say(String(handles.length), handles.length === 1)
    // The ones that sign in are named after this sentence, and those of a single kind too.
    return kinds.length === 1 || kind === 'yes' ? said : `${said} (${handles.join(', ')})`
  })
  return `${clauses.join('; ')}.`
}

/**
 * One account answers `data.check`; several answer `data.checks`, one entry each, with every group's words in the message.
 * @param {TestedPersona[]} tested @param {string} projectId
 * @param {'terminal' | 'envelope'} reader an envelope has each account's note in its entry; a terminal prints it as a line
 * @param {{ platform: string }} [ctx] the shell its commands are for
 * @returns {TestReport}
 */
export function personaTestReport(tested, projectId, reader, ctx = THIS_COMPUTER) {
  if (tested.length === 1) return reportOne(tested[0], projectId, reader, ctx)
  const app = appSaysOf(tested, projectId, ctx)
  const failed = tested.filter(({ status }) => status !== 'ok')
  const groups = groupsOf(failed)
  const noted = tested.filter(({ note }) => note.message !== '')
  const usedSession = (/** @type {'reused' | 'signed_in'} */ session, /** @type {string} */ lead) => {
    const handles = tested.filter(({ status, check }) => status === 'ok' && check.session === session).map(({ persona }) => persona.handle)
    return handles.length === 0 ? '' : ` ${lead}: ${handles.join(', ')}.`
  }
  const sessions = usedSession('signed_in', 'Kovo signed in for this check')
    + usedSession('reused', 'Kovo reused the session it already held, with no new sign-in')
  const same = noted.length === 0
    ? ''
    : ` Same account as another persona: ${noted.map(({ persona }) => persona.handle).join(', ')}.`
      + (reader === 'envelope' ? ' Read their message in data.checks.' : '')
  const notes = noted.map(({ note }) => note.message.trim())
  const told = app.lines.size === 0
    ? []
    : ['Compare what the app says of each account with how you added it' + (reader === 'envelope' ? ' (data.checks[].appSays).' : ':'),
      ...(reader === 'terminal' ? app.lines.values() : [])]
  const lines = [
    countOf(tested) + sessions + same, ...besideSignIns(tested, reader), ...told, ...app.notes, ...groups.map(({ message }) => message), ...(reader === 'terminal' ? notes : []),
  ]
  return {
    status: worstOf(tested),
    message: lines.join(reader === 'terminal' ? '\n' : ' '),
    data: {
      projectId,
      checks: tested.map(({ persona, status, check, note, rateLimit, duplicateOf }) => ({
        persona: testedPersona(persona), status, ...(note.message === '' ? {} : { message: note.message.trim() }),
        ...(app.lines.has(persona.handle) ? { appSays: app.lines.get(persona.handle) } : {}), check, rateLimit, duplicateOf,
      })),
    },
    fixes: [
      // With one group the advice is everyone's; with more, each says whose it is.
      ...groups.flatMap(({ handles, fixes }) =>
        fixes.map(fix => (groups.length === 1 ? fix : { ...fix, text: `${handles.join(', ')}: ${fix.text}` }))),
      ...app.fixes,
      ...noted.flatMap(({ note }) => note.fixes),
    ],
  }
}
