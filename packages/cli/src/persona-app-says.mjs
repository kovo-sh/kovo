// @ts-check
// Who the app says each tested account is, in its own words, next to how the account was added: a wrong seed gives a test
// account another role than its label, and a scan then compares the wrong roles. The server tells what the check page says of
// one account (`src/server/boundary/auth/what-the-app-says.ts`); here the answers of several are compared with each other.
// No field name and no role word is known: a label is never judged, only answers that do not differ. Leaf module: no I/O.
import { verifyFixes } from './persona-verify-request.mjs'

/**
 * @typedef {import('../../../src/server/boundary/auth/app-fact.ts').AppFact} AppFact
 * @typedef {{ text: string, command: string | null }} Fix
 * @typedef {{ handle: string, tenantRef: string | null, privilege: string | null }} Added
 * @typedef {{ persona: Added, page: string, facts: AppFact[], duplicateOf: string[] }} Answer what `page` (method and URL) says
 *   of one account that signs in
 * @typedef {{ lines: Map<string, string>, notes: string[], fixes: Fix[] }} AppSaysReport `lines`: by handle, one short line in
 *   the app's words, for each account the page says something of; `notes`: what is wrong or missing, one sentence each
 */

/** What the server sent, or null: it did not ask, or it is an older one. @param {unknown} raw @returns {AppFact[] | null} */
export function parseAppSays(raw) {
  if (!Array.isArray(raw)) return null
  return raw.flatMap(fact =>
    (typeof fact?.digest === 'string'
      ? [{ name: typeof fact.name === 'string' ? fact.name : null, text: typeof fact.text === 'string' ? fact.text : null,
        digest: fact.digest, own: fact.own === true }]
      : []))
}

/** About how long the app's words in a line may get, and one text in it. */
const LINE_LENGTH = 120
const TEXT_LENGTH = 60

/** @param {AppFact} fact */
const said = ({ name, text }) => (name === null ? `"${text}"` : `${name}: ${text}`)

/** The account as it was added. @param {Added} persona */
function asAdded({ handle, tenantRef, privilege }) {
  const labels = [tenantRef, privilege].filter(label => label !== null)
  return labels.length === 0 ? handle : `${handle} (added as ${labels.join(', ')})`
}

/** Each fact's name with every value it has. @param {AppFact[]} facts @returns {Map<string, string>} */
function valuesByName(facts) {
  /** @type {Map<string, string[]>} */
  const values = new Map()
  for (const { name, digest } of facts) if (name !== null) values.set(name, [...values.get(name) ?? [], digest])
  return new Map([...values].map(([name, all]) => [name, JSON.stringify(all.sort())]))
}

/**
 * The fact names that tell persons apart, not roles or tenants, such as a display name: every account has another value, also two
 * that were added with the same privilege, and two with the same tenant.
 * @param {Answer[]} answers @returns {Set<string>}
 */
function personalNames(answers) {
  const alike = (/** @type {'tenantRef' | 'privilege'} */ label) =>
    answers.some((a, i) => answers.slice(i + 1).some(b => a.persona[label] === b.persona[label]))
  if (!alike('tenantRef') || !alike('privilege')) return new Set()
  const all = answers.map(({ facts }) => valuesByName(facts))
  const names = new Set(all.flatMap(values => [...values.keys()]))
  return new Set([...names].filter(name => {
    const values = all.map(of => of.get(name))
    return !values.includes(undefined) && new Set(values).size === values.length
  }))
}

/**
 * The facts of an account a reader wants first, as one line: what other accounts have another value for, then what stands next
 * to its own name on the page. @param {Answer} answer @param {Set<string>} telling the names whose values differ
 */
function lineOf({ facts }, telling) {
  const own = facts.flatMap((fact, at) => (fact.own ? [at] : []))
  const ranked = facts
    .map((fact, at) => ({
      fact, at, first: fact.name !== null && telling.has(fact.name) ? 0 : 1, away: Math.min(...own.map(o => Math.abs(o - at))),
    }))
    .filter(({ fact }) => fact.text !== null && fact.text.length <= TEXT_LENGTH)
    .sort((a, b) => a.first - b.first || (a.away === b.away ? 0 : a.away - b.away) || a.at - b.at)
  let length = 0
  const shown = ranked.filter(({ fact }) => (length += said(fact).length + 2) <= LINE_LENGTH)
  const words = shown.sort((a, b) => a.at - b.at).map(({ fact }) => said(fact)).join(', ')
  return shown.length === facts.length ? words : `${words}, …`
}

/** @param {AppFact} fact */
const keyOf = ({ name, digest }) => JSON.stringify([name, digest])

/**
 * Accounts of one user get the same name from the app, and it is no less a name for being another account's.
 * @param {Answer[]} answers of one page @returns {Answer[]}
 */
function ownNamesShared(answers) {
  const own = new Set(answers.flatMap(({ facts }) => facts.filter(fact => fact.own).map(keyOf)))
  return answers.map(answer => ({ ...answer, facts: answer.facts.map(fact => ({ ...fact, own: own.has(keyOf(fact)) })) }))
}

/** @param {string[]} items */
const and = items => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`)

/**
 * Accounts that were added with different labels and get one answer, apart from what names each of them.
 * @param {Answer[]} answers of one page @param {Set<string>} personal @returns {string[]}
 */
function sameAnswerNotes(answers, personal) {
  const isOwn = (/** @type {AppFact} */ fact) => fact.own || (fact.name !== null && personal.has(fact.name))
  /** @type {Map<string, Answer[]>} */
  const groups = new Map()
  for (const answer of answers) {
    const key = JSON.stringify(answer.facts.filter(fact => !isOwn(fact)).map(keyOf).sort())
    groups.set(key, [...groups.get(key) ?? [], answer])
  }
  return [...groups.values()].flatMap(group => {
    // Accounts already told to be one user need no second reason.
    const users = group.filter(({ persona, duplicateOf }, i) =>
      !group.slice(0, i).some(before => duplicateOf.includes(before.persona.handle) || before.duplicateOf.includes(persona.handle)))
    const labels = new Set(users.map(({ persona }) => JSON.stringify([persona.tenantRef, persona.privilege])))
    if (labels.size < 2) return []
    const [first, ...others] = users.map(({ facts }) => new Set(facts.map(keyOf)))
    const differs = (/** @type {AppFact} */ fact) => others.some(keys => !keys.has(keyOf(fact))) || !first.has(keyOf(fact))
    const names = [...new Set(users.flatMap(({ facts }) => facts.filter(differs).map(({ name }) => name ?? 'name')))]
    const apart = names.length === 0 ? '' : `, apart from what names each of them (${names.join(', ')})`
    return [`${and(users.map(({ persona }) => asAdded(persona)))} get the same answer about themselves from ${users[0].page}${apart}. `
      + 'Either the test data does not give them the role and tenant you added them with, or this page does not show those: check '
      + 'the seed before you scan.']
  })
}

/**
 * What the app says of each account that signs in, and what of it a reader must act on.
 * @param {Answer[]} answers @param {string} projectId @param {{ platform: string }} ctx the shell its commands are for
 * @returns {AppSaysReport}
 */
export function appSaysReport(answers, projectId, ctx) {
  /** @type {Map<string, string>} */
  const lines = new Map()
  /** @type {string[]} */
  const notes = []
  /** @type {string[]} */
  const again = []
  for (const page of new Set(answers.map(answer => answer.page))) {
    const here = ownNamesShared(answers.filter(answer => answer.page === page))
    const personal = personalNames(here)
    const all = here.map(({ facts }) => valuesByName(facts))
    const names = new Set(all.flatMap(values => [...values.keys()]))
    const telling = new Set([...names].filter(name => !personal.has(name) && new Set(all.map(of => of.get(name))).size > 1))
    // A page speaks of an account when it names it, or when a field has another value for another account.
    const speaks = here.filter(({ facts }) => facts.some(({ own, name }) => own || (name !== null && telling.has(name))))
    for (const answer of speaks) lines.set(answer.persona.handle, `${asAdded(answer.persona)}: ${lineOf(answer, telling)}`)
    const same = sameAnswerNotes(speaks, personal)
    notes.push(...same)
    if (same.length > 0) again.push(...speaks.map(({ persona }) => persona.handle))
    const silent = here.filter(answer => !speaks.includes(answer)).map(({ persona }) => persona.handle)
    if (silent.length === 0) continue
    notes.push(`${page} does not show who is signed in, so check yourself that ${and(silent)} ${silent.length > 1 ? 'have' : 'has'} the role `
      + 'and tenant you gave, or name a page that shows them.')
    again.push(...silent)
  }
  const test = ['persona', 'test', ...again, '--project', projectId]
  const fixes = again.length === 0
    ? []
    : verifyFixes(ctx, test, 'Name a path that shows who is signed in, best the one that returns the user\'s own record with its role and tenant')
  return { lines, notes, fixes }
}
