// Where each vendor of a lab stands, and what Kovo tells the user about it: the report line of a decided vendor, or the
// fake / test / off question, with its options and recommendation, for one that needs the user's choice. Works only on
// the parsed vendors (`lab-vendor-catalog.mjs`) and reads or writes no file.
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-vendor-catalog.mjs').LabVendor & { oldLibrary: string | null }} LabVendor `oldLibrary`: the app's library
 *   of an `accountless` vendor when it works with no development app Kovo could create (`oldClerkLibrary`), else null
 * @typedef {import('./lab-vendor-catalog.mjs').VendorSpec} VendorSpec
 * @typedef {import('./lab-vendor-catalog.mjs').VendorUse} VendorUse
 * @typedef {{ vendor: string, use: VendorUse | 'not_covered', decidedBy: 'kovo' | 'user' | 'lab.json', untested: string[], note: string,
 *   routes: string[] }} VendorReport one decided vendor as the ready envelope reports it (`note`: the one line for the
 *   user; `routes`: each vendor host the lab routes to Kovo's fake, as `api.stripe.com -> Kovo fake Stripe`)
 * @typedef {{ use: VendorUse, text: string, command: string }} VendorOption
 * @typedef {{ vendor: string, question: string, lacks: string[], recommended: VendorUse, options: VendorOption[] }}
 *   VendorQuestion `recommended`: `test` when the fake lacks a used sign-in feature and the vendor has a test mode; when
 *   every use is `other`, `test` if the vendor has a test mode, else `off`
 */

/** The feature id every vendor has for calls no other id names. */
const OTHER = 'other'
const UNNAMED_CALLS = 'calls Kovo has no feature id for'

/** The used features the fake lacks. @param {VendorSpec} spec @param {string[]} uses */
export const lacking = (spec, uses) => uses.filter(id => spec.features.find(f => f.id === id)?.fake !== 'works')

/** Used feature ids in words the user can read. @param {string[]} uses */
export const usesText = uses => uses.map(id => (id === OTHER ? UNNAMED_CALLS : id)).join(', ')

/** What the scan misses on Kovo's fake. @param {string[]} lacks used features the fake lacks (at least one) */
function fakeGapText(lacks) {
  const named = lacks.filter(id => id !== OTHER)
  return [
    ...(named.length ? [`${named.join(', ')} not tested`] : []),
    ...(lacks.includes(OTHER) ? [`${UNNAMED_CALLS} may get wrong answers`] : []),
  ].join('; ')
}

/** No used feature is one the fake is known to answer or lack. @param {LabVendor} v */
const onlyUnnamedCalls = v => v.uses.every(id => id === OTHER)

/**
 * The option a vendor question recommends, from the fake's declared features alone: the vendor's test mode when the
 * fake lacks a used feature of the app's browser sign-in (Kovo's personas could not sign in through it), else the fake.
 * An app whose every use is `other` gets nothing checked from the fake: test mode when the vendor has one, else off.
 * @param {LabVendor} v @returns {VendorUse}
 */
export function recommendedUse(v) {
  if (onlyUnnamedCalls(v)) return v.spec.testKey === null ? 'off' : 'test'
  if (v.spec.testKey === null) return 'fake'
  const lacks = lacking(v.spec, v.uses)
  return v.spec.features.some(f => f.fake === 'lacks' && f.signIn && lacks.includes(f.id)) ? 'test' : 'fake'
}

/** Whether the vendor's test mode runs only on the user's own keys. @param {LabVendor} v */
const needsOwnKeys = v => v.spec.accountless && v.oldLibrary !== null

/** Why the app needs the user's own keys, and where they come from. @param {LabVendor} v */
function ownKeysText({ name, spec: { label }, oldLibrary }) {
  return `This app needs the user's own ${label} development keys, because its ${label} library is old (${oldLibrary}) and a new ` +
    `${label} app, such as Kovo could create, lets nobody sign in with it. Kovo reads the keys from the app's local env files ` +
    `(such as .env.local); when they are not there, the user types them in their own terminal with \`${useTest(name)}\``
}

/** The vendor's test mode as the question offers it, between its other choices. @param {LabVendor} v */
export function testModeOffer(v) {
  const { label, testKey, accountless } = v.spec
  if (testKey === null) return ''
  if (!accountless) return ` your ${label} test account,`
  return needsOwnKeys(v)
    ? ` ${label} test mode (on the user's own ${label} development keys),`
    : ` ${label} test mode (the app's own ${label} development keys, else a development app Kovo creates),`
}

/** The question's closing recommendation. @param {LabVendor} v @param {VendorUse} use */
export function recommendation(v, use) {
  const { label } = v.spec
  if (use === 'fake') return `Recommended: the fake, which makes no real ${label} calls.`
  const own = needsOwnKeys(v) ? ` ${ownKeysText(v)}.` : ''
  const setup = v.spec.accountless && own === ''
    ? ` (no ${label} account or user setup needed now: the app's own development keys, else an app Kovo creates)`
    : ''
  if (onlyUnnamedCalls(v)) {
    const why = `because the app makes only ${label} ${UNNAMED_CALLS}, so the fake checks nothing the app uses`
    return use === 'test'
      ? `Recommended: ${label} test mode${setup}, ${why}.${own}`
      : `Recommended: off, ${why}, and ${label} has no test mode.`
  }
  return `Recommended: ${label} test mode${setup}, because Kovo's test accounts sign in through ${label} and the fake ` +
    `has no browser sign-in.${own}`
}

/** @param {string} name @param {VendorSpec} spec @param {string[]} uses @param {VendorUse} use @param {'kovo' | 'user'} by
 * @returns {VendorReport} */
function vendorReport(name, spec, uses, use, by) {
  const { label } = spec
  switch (use) {
    case 'fake': {
      const untested = lacking(spec, uses)
      const testMode = spec.accountless ? `${label} test mode` : 'your test account'
      const offer = by === 'kovo' && spec.testKey !== null ? `; ask to use ${testMode} instead` : ''
      const note = untested.length ? `${label} faked; ${fakeGapText(untested)}` : `${label}: using Kovo fake${offer}`
      const routes = spec.hosts.map(host => `${host} -> Kovo fake ${label}`)
      return { vendor: name, use, decidedBy: by, untested, note, routes }
    }
    case 'test': {
      // Test mode runs against the real vendor, which still cannot reach into the lab for some used features.
      const gaps = spec.testGaps.filter(g => uses.includes(g.id))
      const mode = spec.accountless ? `${label} test mode (a development app, no ${label} account needed)` : `your ${label} test account`
      const untested = gaps.length ? `; ${gaps.map(g => `${g.id} not tested (${g.gap})`).join('; ')}` : ''
      return { vendor: name, use, decidedBy: by, untested: gaps.map(g => g.id), note: `${label}: using ${mode}${untested}`, routes: [] }
    }
    case 'off':
      return { vendor: name, use, decidedBy: by, untested: uses, note: `${label} off; not tested: ${usesText(uses)}`, routes: [] }
    default:
      throw new Error(`unexpected vendor use ${JSON.stringify(use)}`)
  }
}

/** The command that picks a vendor's test mode. @param {string} name */
export const useTest = name => kovoCommand(['lab', 'vendor', name, '--use', 'test'])

/**
 * The fake / test / off options for a vendor question. @param {LabVendor} v @param {string} fakeText the fake's option
 * @returns {VendorOption[]}
 */
export function vendorOptions(v, fakeText) {
  const { label, testKey } = v.spec
  const calls = `Real calls to ${v.spec.hosts.join(', ')} and the app's Frontend API`
  const command = use => kovoCommand(['lab', 'vendor', v.name, '--use', use, '--json'])
  /** @type {VendorOption[]} */
  const options = [{ use: 'fake', text: fakeText, command: command('fake') }]
  if (testKey !== null)
    options.push({
      use: 'test',
      text: needsOwnKeys(v)
        ? `${label} test mode. ${ownKeysText(v)}. Kovo's test accounts are created in that instance. ${calls}`
        : v.spec.accountless
          ? `${label} test mode: your app's own ${label} development keys when its local env files (such as .env.local) hold ` +
            `them, and Kovo's test accounts are created in that instance; else Kovo creates a ${label} development app for ` +
            `this lab with no ${label} account. ${calls}; the user may type other development keys in their own terminal instead`
          : `Your ${label} test account: real test-mode calls to ${v.spec.hosts.join(', ')}; the user types a ${testKey.prefixes[0]}... ` +
            'key in their own terminal',
      command: command('test'),
    })
  options.push({ use: 'off', text: `No ${label}. Not tested: ${usesText(v.uses)}`, command: command('off') })
  return options
}

/** What each choice means for the scan, one short sentence each. @param {LabVendor} v */
export function choiceMeanings(v) {
  const { label, testKey } = v.spec
  const test = testKey === null ? '' : ` Test mode: the scan also covers real ${label} test-mode answers, over the internet.`
  return `Fake: the scan runs offline, and app paths that need an answer the fake gets wrong may fail or be missed.${test} ` +
    `Off: ${label} calls fail, so the scan skips the app features that need them.`
}

/**
 * One question for a vendor whose fake lacks a used feature nobody accepted.
 * @param {LabVendor} v @param {string} why what changed since an earlier decision ('' for a first question)
 * @returns {VendorQuestion}
 */
function vendorQuestion(v, why) {
  const { label } = v.spec
  const lacks = lacking(v.spec, v.uses)
  const gaps = lacks.map(id => {
    if (id === OTHER) return `${UNNAMED_CALLS}, which the fake may not answer correctly`
    const feature = v.spec.features.find(f => f.id === id)
    return feature?.fake === 'lacks' ? `${id} (${feature.gap})` : id
  })
  const options = vendorOptions(v, `Kovo's ${label} fake: ${fakeGapText(lacks)}`)
  const recommended = recommendedUse(v)
  const question =
    `${why}The app uses ${label} (${usesText(v.uses)}), and Kovo's ${label} fake does not cover ${gaps.join('; ')}. Use ` +
    `the fake,${testModeOffer(v)} or turn ${label} off? ${choiceMeanings(v)} ${recommendation(v, recommended)}`
  return { vendor: v.name, question, lacks, recommended, options }
}

/**
 * Where one vendor stands at this boot: a decision to report, Kovo's fake to record, or a question for the user. A
 * Kovo decision holds only while the fake covers every used feature; a user decision holds unless the user picked the
 * fake and the app now uses a feature it lacks that the user did not accept.
 * @param {LabVendor} v
 * @returns {{ kind: 'report', report: VendorReport } | { kind: 'record_fake', report: VendorReport }
 *   | { kind: 'ask', question: VendorQuestion }}
 */
export function settleVendor(v) {
  const lacks = lacking(v.spec, v.uses)
  const { decision } = v
  const { label } = v.spec
  if (decision.kind === 'decided' && decision.decidedBy === 'user') {
    const unaccepted = decision.use === 'fake' ? lacks.filter(id => !decision.accepted.includes(id)) : []
    if (unaccepted.length === 0)
      return { kind: 'report', report: vendorReport(v.name, v.spec, v.uses, decision.use, 'user') }
    const why = `The user picked Kovo's ${label} fake, but the app now also uses ${usesText(unaccepted)}. `
    return { kind: 'ask', question: vendorQuestion(v, why) }
  }
  if (lacks.length > 0) {
    const why = decision.kind === 'decided' ? `Kovo had picked "${decision.use}" for ${label} before the app's uses changed. ` : ''
    return { kind: 'ask', question: vendorQuestion(v, why) }
  }
  const report = vendorReport(v.name, v.spec, v.uses, 'fake', 'kovo')
  return decision.kind === 'decided' && decision.use === 'fake' ? { kind: 'report', report } : { kind: 'record_fake', report }
}

/** @param {VendorQuestion[]} questions @returns {{ kind: 'ask', reason: string, questions: VendorQuestion[] }} */
export function askVendors(questions) {
  const reason =
    `Kovo needs the user's choice for ${questions.map(q => q.vendor).join(', ')}. Ask the user each question in ` +
    'data.vendorQuestions as written, then run the command of the option they pick; never pick test mode for them. ' +
    questions.map(q => q.question).join(' ')
  return { kind: 'ask', reason, questions }
}
