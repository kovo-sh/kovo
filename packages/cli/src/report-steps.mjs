// The "How to reproduce" section of the report, and the plain title of a finding. The server reads the steps from the run's
// evidence (`src/shared/finding-reproduction.ts`); this module only lays them out.

/**
 * @typedef {{ text: string, command: string | null, fills: string[], look: string }} ReproductionStep
 * @typedef {{ kind: 'steps', accounts: string[], steps: ReproductionStep[], script: string }
 *   | { kind: 'incomplete' | 'no_request', why: string }} ReproductionSteps `incomplete`: the rest would show nothing
 * @typedef {{ findingId: string, title: string, className: string | null, note: string | null,
 *   reproduction: ReproductionSteps }} FindingReproduction
 * @typedef {{ kind: 'given', found: FindingReproduction[] } | { kind: 'not_given', reason: string }} ReproductionsRead
 */

/** Markdown fence that never closes early on content holding backticks. */
export function fenced(lang, text) {
  return `\`\`\`${lang}\n${String(text).replace(/```/g, "'''")}\n\`\`\``
}

/** The server's word on one finding, `null` when it gave none. @param {ReproductionsRead} read @param {string} findingId */
export function reproductionOf(read, findingId) {
  return read.kind === 'given' ? read.found.find(r => r.findingId === findingId) ?? null : null
}

const stepLines = ({ text, command, fills, look }, i) => [
  '', `**Step ${i + 1}.** ${text}`,
  ...(command === null ? [] : ['', fenced('bash', command)]),
  ...(fills.length > 0 ? ['', 'What belongs in each `[redacted]`:', '', ...fills.map(fill => `- ${fill}`)] : []),
  '', look,
]

/**
 * @param {ReproductionsRead} read @param {{ id: string, curl: string | null }} finding `curl`: what the replay spec names
 * @param {string} runUrl @returns {string[]}
 */
export function reproduceLines(read, { id, curl }, runUrl) {
  const found = reproductionOf(read, id)
  const note = found?.note ? ['', `What the scan itself wrote: ${found.note}`] : []
  const steps = found?.reproduction
  if (steps?.kind === 'steps') {
    return [
      'Run this only against an app you may test. The addresses and ids are those of Kovo\'s run; put your own in their place.',
      ...(steps.accounts.length > 0 ? ['', `Test accounts: ${steps.accounts.join(', ')}.`] : []),
      ...steps.steps.flatMap(stepLines),
      ...note,
    ]
  }
  const unread = read.kind === 'not_given' ? `The Kovo server gave no steps: ${read.reason}` : 'Kovo has no steps on record.'
  const whyNot = steps?.why ?? unread
  if (curl !== null && steps?.kind !== 'incomplete') {
    return [
      `${whyNot} This request belongs to the finding, but it may not be the whole way. See the run: ${runUrl}`,
      '', fenced('bash', curl), '', 'Replace each `[redacted]` with the value of your own test account.', ...note,
    ]
  }
  return [`${whyNot} See the run: ${runUrl}`, ...note]
}
