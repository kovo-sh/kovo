// @ts-check
// Who the app says each tested account is, in its own words, next to how the account was added: a wrong seed gives a test
// account another role than its label, and a scan then compares the wrong roles. The server tells what the check page says of
// one account (`src/server/boundary/auth/what-the-app-says.ts`); here the answers of several are compared with each other.
// No field name and no role word is known: a label is never judged, only answers that do not differ. Leaf module: no I/O.
import { verifyFixes } from './persona-verify-request.mjs'

/**
 * @typedef {import('../../../src/server/boundary/auth/app-fact.ts').AppFact} AppFact
 * @typedef {import('../../../src/server/boundary/auth/app-fact.ts').AppSays} AppSays
 * @typedef {{ text: string, command: string | null }} Fix
 * @typedef {{ handle: string, tenantRef: string | null, privilege: string | null }} Added
 * @typedef {{ persona: Added, page: string, duplicateOf: string[] } & AppSays} Answer what `page` (method and URL) says
 *   of one account that signs in
 * @typedef {{ lines: Map<string, string>, notes: string[], fixes: Fix[] }} AppSaysReport `lines`: by handle, one short line in
 *   the app's words, for each account the page says something of; `notes`: what is wrong or missing, one sentence each
 */

/** What the server sent, or null: it did not ask, or it is an older one. @param {unknown} raw @returns {AppSays | null} */
export function parseAppSays(raw) {
  const { facts, listsOthers, unclear } = /** @type {any} */ (raw ?? {})
  if (!Array.isArray(facts)) return null
  const lists = Array.isArray(unclear) ? unclear : []
  return { listsOthers: listsOthers === true, unclear: lists.flatMap(one =>
    (typeof one?.list === 'string' && typeof one.others === 'string' ? [{ list: one.list, others: one.others }] : [])),
  facts: facts.flatMap(fact =>
    (typeof fact?.digest === 'string'
      ? [{ name: typeof fact.name === 'string' ? fact.name : null, text: typeof fact.text === 'string' ? fact.text : null,
        digest: fact.digest, own: fact.own === true }]
      : [])) }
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

/** Each fact's name with every value it has. @param {readonly AppFact[]} facts @returns {Map<string, string>} */
function valuesByName(facts) {
  /** @type {Map<string, string[]>} */
  const values = new Map()
  for (const { name, digest } of facts) if (name !== null) values.set(name, [...values.get(name) ?? [], digest])
  return new Map([...values].map(([name, all]) => [name, JSON.stringify(all.sort())]))
}

/** The record a field of a JSON answer stands in: `users.roles` of `users.roles.name`. @param {string} name */
const recordOf = name => name.slice(0, Math.max(0, name.lastIndexOf('.')))

/**
 * The fact names that tell persons apart, not roles or tenants, such as a display name: every account has another value, also two
 * that were added with the same privilege, and two with the same tenant. Such a field stands in the record that names the account:
 * one in a record inside it (`users.roles.name`) tells of something else. So does one that has a label of an account as its value.
 * @param {Answer[]} answers @returns {Set<string>}
 */
function personalNames(answers) {
  const alike = (/** @type {'tenantRef' | 'privilege'} */ label) =>
    answers.some((a, i) => answers.slice(i + 1).some(b => a.persona[label] === b.persona[label]))
  if (!alike('tenantRef') || !alike('privilege')) return new Set()
  const all = answers.map(({ facts }) => valuesByName(facts))
  const names = new Set(all.flatMap(values => [...values.keys()]))
  const facts = answers.flatMap(answer => answer.facts)
  const records = new Set(facts.flatMap(({ own, name }) => (own && name !== null ? [recordOf(name)] : [])))
  const labels = new Set(answers.flatMap(({ persona }) => [persona.tenantRef, persona.privilege]).map(label => label?.toLowerCase()))
  const labelled = new Set(facts.filter(({ own, text }) => !own && text !== null && labels.has(text.toLowerCase())).map(({ name }) => name))
  return new Set([...names].filter(name => {
    if (labelled.has(name) || (records.size > 0 && !records.has(recordOf(name)))) return false
    const values = all.map(of => of.get(name))
    return !values.includes(undefined) && new Set(values).size === values.length
  }))
}

/**
 * The facts of an account a reader wants, as one line: first what other accounts have another value for, beside their names, then
 * what stands next to its own name on the page. @param {Answer} answer @param {Set<string>} telling the names whose values differ
 */
function lineOf({ facts, unclear }, telling) {
  const own = facts.flatMap((fact, at) => (fact.own ? [at] : []))
  const ranked = facts
    .map((fact, at) => ({
      fact, at, first: !fact.own && fact.name !== null && telling.has(fact.name) ? 0 : 1, away: Math.min(...own.map(o => Math.abs(o - at))),
    }))
    .filter(({ fact }) => fact.text !== null && fact.text.length <= TEXT_LENGTH)
    .sort((a, b) => a.first - b.first || (a.away === b.away ? 0 : a.away - b.away) || a.at - b.at)
  let length = 0
  const shown = ranked.filter(({ fact }) => {
    const longer = length + said(fact).length + 2
    if (longer > LINE_LENGTH) return false
    length = longer
    return true
  })
  const words = shown.sort((a, b) => a.first - b.first || a.at - b.at).map(({ fact }) => said(fact)).join(', ')
  return shown.length === facts.length && unclear.length === 0 ? words : `${words}, …`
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

/** The words of a text: runs of letters and digits, in lower case. @param {string} text */
const wordsOf = text => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []

/** `words` without each place where all of `part` stands. @param {string[]} words @param {string[]} part @returns {string[]} */
function without(words, part) {
  const rest = [...words]
  for (let at = 0; part.length > 0 && at + part.length <= rest.length;) {
    if (part.every((word, i) => rest[at + i] === word)) rest.splice(at, part.length)
    else at++
  }
  return rest
}

/**
 * Does the page show `account` with its own `label`, and not with the `other` account's? Only a text that names the account counts,
 * such as "ada (admin, Acme)": what stands beside its name there. A text that is the other label and nothing else says the opposite.
 * @param {Answer} account @param {string} label @param {string} other
 */
function showsLabel({ persona, facts }, label, other) {
  const [own, others] = [wordsOf(label), wordsOf(other)]
  const texts = facts.flatMap(({ name, text, own: names }) => (name === null && text !== null ? [{ text, names }] : []))
  if (texts.some(({ text }) => wordsOf(text).length > 0 && without(wordsOf(text), others).length === 0)) return false
  const handle = persona.handle.toLowerCase()
  /** As it is written: in "admin-acme (admin, Acme)" the same words stand twice, and only the first two are the name. */
  const beside = (/** @type {string} */ text) => {
    const [before, ...after] = text.toLowerCase().split(handle)
    // Of an account called `admin`, only the first `admin` is taken for its name.
    return `${before} ${after.join(handle === label.toLowerCase() ? handle : ' ')}`
  }
  return texts.some(({ text, names }) => {
    if (!names) return false
    const said = wordsOf(beside(text))
    const rest = without(said, own)
    return rest.length < said.length && without(rest, others).length === rest.length
  })
}

/**
 * Does the page tell two accounts apart by a label they were added with? A first page often has the name, the role and the company in
 * one text, which counts as the account's name. @param {Answer} a @param {Answer} b
 */
const toldApart = (a, b) =>
  /** @type {const} */ (['tenantRef', 'privilege']).some(kind => {
    const [ofA, ofB] = [a.persona[kind], b.persona[kind]]
    return ofA !== null && ofB !== null && ofA !== ofB && showsLabel(a, ofA, ofB) && showsLabel(b, ofB, ofA)
  })

/** @param {Added} persona */
const labelsOf = ({ tenantRef, privilege }) => JSON.stringify([tenantRef, privilege])

/**
 * What `answer` has in lists that may hold values of the account. One that another account sees with the same texts is a list of
 * people, and says nothing more of either. @param {Answer} answer @param {Answer[]} answers of one page
 */
const perhapsOwn = (answer, answers) =>
  answer.unclear
    .filter(({ list }) => !answers.some(other => other !== answer && other.unclear.some(one => one.list === list)))
    .map(({ others }) => others)
    .sort()

/**
 * Accounts that were added with different labels and get one answer, apart from what names each of them.
 * @param {Answer[]} answers of one page @param {Set<string>} personal
 * @returns {{ note: string, isFault: boolean }[]} `isFault`: false when only their tenants differ, which an app without tenants
 *   has nothing to say of
 */
function sameAnswerNotes(answers, personal) {
  const isOwn = (/** @type {AppFact} */ fact) => fact.own || (fact.name !== null && personal.has(fact.name))
  /** @type {Map<string, Answer[]>} */
  const groups = new Map()
  for (const answer of answers) {
    const key = JSON.stringify([answer.facts.filter(fact => !isOwn(fact)).map(keyOf).sort(), perhapsOwn(answer, answers)])
    groups.set(key, [...groups.get(key) ?? [], answer])
  }
  return [...groups.values()].flatMap(group => {
    // Accounts already told to be one user need no second reason.
    const single = group.filter(({ persona, duplicateOf }, i) =>
      !group.slice(0, i).some(before => duplicateOf.includes(before.persona.handle) || before.duplicateOf.includes(persona.handle)))
    const users = single.filter(a => single.some(b => labelsOf(a.persona) !== labelsOf(b.persona) && !toldApart(a, b)))
    if (users.length === 0) return []
    const [first, ...others] = users.map(({ facts }) => new Set(facts.map(keyOf)))
    const differs = (/** @type {AppFact} */ fact) => others.some(keys => !keys.has(keyOf(fact))) || !first.has(keyOf(fact))
    const names = [...new Set(users.flatMap(({ facts }) => facts.filter(differs).map(({ name }) => name ?? 'name')))]
    const apart = names.length === 0 ? '' : `, apart from what names each of them (${names.join(', ')})`
    const same = `${and(users.map(({ persona }) => asAdded(persona)))} get the same answer about themselves from ${users[0].page}${apart}. `
    // Not one word apart: they may be one user, whatever their labels.
    const isFault = names.length === 0 || new Set(users.map(({ persona }) => persona.privilege)).size > 1
    return [{
      isFault,
      note: same + (isFault
        ? 'Either the test data does not give them the role and tenant you added them with, or this page does not show those: check '
          + 'the seed before you scan.'
        : 'You gave them no different roles, and in an app without tenants that is how two ordinary users look: then nothing is wrong. '
          + 'If the app has tenants, either the test data puts them in one or this page does not show it: check the seed before you scan.'),
    }]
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
    notes.push(...same.map(({ note }) => note))
    if (same.some(({ isFault }) => isFault)) again.push(...speaks.map(({ persona }) => persona.handle))
    for (const lists of [false, true]) {
      const silent = here.filter(answer => !speaks.includes(answer) && answer.listsOthers === lists).map(({ persona }) => persona.handle)
      if (silent.length === 0) continue
      const why = lists ? 'lists several people or things and does not tell who is signed in' : 'does not show who is signed in'
      notes.push(`${page} ${why}, so check yourself that ${and(silent)} ${silent.length > 1 ? 'have' : 'has'} the role `
        + 'and tenant you gave, or name a page that shows them.')
      again.push(...silent)
    }
  }
  const test = ['persona', 'test', ...again, '--project', projectId]
  const fixes = again.length === 0
    ? []
    : verifyFixes(ctx, test, 'Name a path that shows who is signed in, best the one that returns the user\'s own record with its role and tenant')
  return { lines, notes, fixes }
}
