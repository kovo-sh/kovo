// Readable scan results in the user's repo: after a scan, Kovo writes `<repo>/.kovo/runs/<run-id>/` (gitignored
// through `.kovo/.gitignore`) with
//
//   report.md       summary + one section per reportable finding (title, severity, source, route, proof, the steps to repeat it)
//                   + a part of its own for the findings seen live and judged, but not proven (`finding-levels.mjs`)
//                   + the routes Kovo found and never sent a request to, the addresses it did not cover, and whether the scan had
//                   private copies of the lab
//   findings.json   every listed finding as `findingDetail` projects it (stable field names, `reportable` flag), and those seen
//                   live and judged; `level` tells them apart (null: Kovo stands for neither), `levels` counts each level
//   findings.sarif  the server's own SARIF 2.1.0 export (the same log `kovo scan` gates CI on), redacted
//   run.json        id, app, start/end, budget, spend, status, whether the browser could start (`browserStarts`), what of the app the lab leaves out (`notCovered`), and which addresses
//                   of the project the scan covers (`addresses`, null: not recorded), and how many proof attempts a complete run
//                   could not finish, by cause (`unfinishedChecks`, null: the run is not complete; `atEnd`: those in a row at its end)
//
// Full evidence (raw exchanges, transcripts) stays in the server. What the files say of the app:
//   cited source    is named by file and lines, and never quoted: a cited line can hold a password
//   a patch         (SARIF `insertedContent.text`) is whole, so whoever applies it gets the code that was verified: only secrets of a
//                   known shape go (private keys, URL passwords, JWTs, known tokens), a password it writes under any name stays
//   prose           goes through the redactor: credentials, cookies and auth headers, by their name or their shape. What the finding's
//                   own text says in words can still name a value, and so can the app's security policy where a SARIF cites it
//   a fingerprint   (SARIF `fingerprints`, `partialFingerprints` of a result) is a hash the server made, and stays: tools tell
//                   findings apart by it
// Each file is written through tmp + fsync + rename.
import { existsSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { appFolders, knownFolder } from './app-folder.mjs'
import { gitTopLevel } from './app-pick.mjs'
import { browserStartsNote, browserStartsOf } from './browser-starts.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { LEVEL_NAMES, LIVE_VERIFIED, LIVE_VERIFIED_MEANS } from './finding-levels.mjs'
import {
  SEVERITY_RANK, findingDetail, findingProjection, isListedFinding, isSensitiveName, omittedPlacesLine, redactCode, redactText,
} from './fix-prompt.mjs'
import { labProjectName } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { databaseGap } from './lab-database.mjs'
import { ensureLabGitignore, readLabManifest } from './lab-repo-config.mjs'
import { liveVerifiedCount } from './live-verified.mjs'
import { reproduceLines, reproductionOf } from './report-steps.mjs'
import { scanCoverage } from './scan-scope.mjs'
import { loadSetupState, labProjectId } from './setup-state.mjs'
import { elapsedText } from './terminal-progress.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {{ kind: 'recorded', found: number, requested: number, proved: number, notRequested: string[] }
 *   | { kind: 'not_recorded' }} RouteSurface `not_recorded`: an older server or report, never the same as zero routes
 */

/**
 * The routes the run's latest report says Kovo found (`coverageSummary.surface`, `src/shared/coverage-summary.ts`).
 * Counts that do not add up are not repeated to the user. @param {any} runData @returns {RouteSurface}
 */
export function routeSurface(runData) {
  const s = runData?.reports?.[0]?.body?.coverageSummary?.surface
  const isCount = n => Number.isSafeInteger(n) && n >= 0
  const addsUp = s?.kind === 'recorded' && [s.found, s.requested, s.proved].every(isCount) && s.proved <= s.requested
    && Array.isArray(s.notRequested) && s.notRequested.length === s.found - s.requested
  if (!addsUp) return { kind: 'not_recorded' }
  // One list item per route: a name never opens a line of its own.
  const notRequested = s.notRequested.map(name => String(name).replace(/\s+/g, ' '))
  return { kind: 'recorded', found: s.found, requested: s.requested, proved: s.proved, notRequested }
}

/**
 * @typedef {{ kind: 'used', copies: number, refusals: string[] } | { kind: 'lost', copies: number, reason: string, refusals: string[] } | { kind: 'refused', refusals: string[] } | { kind: 'not_asked' }
 *   | { kind: 'not_offered' } | { kind: 'not_recorded' }} LabCopies what the run got of private copies of its lab
 *   (`src/server/app/rpc/run-lab-copies.ts`). `not_recorded`: an older server, which does not say
 */

/** @param {any} runData @returns {LabCopies} */
function labCopiesOf(runData) {
  const { kind, copies, reason, refusals } = runData?.labCopies ?? {}
  // One line in the report: a reason never opens a line of its own.
  const inLine = (/** @type {unknown} */ text) => String(text).replace(/\s+/g, ' ')
  const reasons = Array.isArray(refusals) ? refusals.map(inLine) : []
  if (kind === 'lost' && Number.isSafeInteger(copies) && copies > 0) return { kind, copies, reason: inLine(reason), refusals: reasons }
  if (kind === 'used' && Number.isSafeInteger(copies) && copies > 0) return { kind, copies, refusals: reasons }
  if (kind === 'refused' && reasons.length > 0) return { kind, refusals: reasons }
  return kind === 'not_asked' || kind === 'not_offered' ? { kind } : { kind: 'not_recorded' }
}

/**
 * How long the lab stood still for its private copies. @param {any} standstill `RunLabStandstill` of the server; an older one says nothing
 * @returns {string} with a space before it; '' when it never did
 */
function standstillText(standstill) {
  const { kind, ms } = standstill ?? {}
  if (kind === 'over' && Number.isFinite(ms)) {
    const long = ms < 1_000 ? 'less than a second' : elapsedText(ms)
    return ` While Kovo copied its data, the app in the lab stood still: ${long} in all.`
  }
  const isOpen = kind === 'now' || kind === 'not_known'
  return isOpen ? ' While Kovo copied its data, the app in the lab stood still; Kovo does not know for how long.' : ''
}

/** What working on the lab itself means for a scan. */
const ON_THE_LAB = 'The scan worked on the lab itself, and proved a change to its data only when the app showed that change in its answers.'

/**
 * Whether the scan had private copies of the lab, and when not, why. @param {LabCopies} copies
 * @param {ReturnType<typeof leftOut>} gaps @returns {string[]} no line when there is nothing to say, or "Not tested" says it
 */
function copyLines(copies, gaps) {
  const because = refusals => refusals.map(reason => ` ${reason}.`).join('')
  switch (copies.kind) {
    case 'used': {
      const some = copies.refusals.length === 0 ? '' : ` More could not be had at times.${because(copies.refusals)}`
      return [`Private copies: this scan used ${copies.copies} of the lab, so what it did there did not touch the lab itself.${some}`]
    }
    case 'lost': {
      const some = copies.refusals.length === 0 ? '' : ` Before that, more could not be had at times.${because(copies.refusals)}`
      const used = `this scan used ${copies.copies} of the lab, and what it did there did not touch the lab itself`
      const later = `Later tests ran on the lab itself. ${copies.reason}. There the scan proved a change to its data only when the app showed it`
      return [`Private copies: ${used}. ${later}.${some}`]
    }
    case 'refused':
      return [`Private copies: this scan had none of the lab.${because(copies.refusals)} ${ON_THE_LAB}`]
    case 'not_asked':
      return ['Private copies: this scan used none of the lab, because no proof needed one.']
    case 'not_offered':
      return gaps.isLab && gaps.database === null ? [`Private copies: none, because this Kovo makes none of this lab. ${ON_THE_LAB}`] : []
    case 'not_recorded':
      return []
    default:
      throw new Error(`Unexpected lab copies: ${JSON.stringify(copies)}`)
  }
}

/**
 * What the run says of proof attempts it could not finish. Only a complete run has an account of them, and an older server sends none:
 * that is "not recorded", never "nothing was lost". @param {any} runData
 * @returns {{ account: object | null, lines: string[] }} `account`: as the server stores it (`src/shared/unfinished-checks.ts`)
 */
function unfinishedChecks({ run, unfinishedNote }) {
  if (run.status !== 'complete' && run.status !== 'completed') return { account: null, lines: [] }
  if (run.unfinishedChecks === undefined)
    return { account: { kind: 'not_recorded' }, lines: ['This Kovo server did not say whether all checks could be finished.'] }
  return { account: run.unfinishedChecks, lines: typeof unfinishedNote === 'string' ? [unfinishedNote] : [] }
}

/** Repo-relative directory holding one subdirectory per exported run. */
const RUNS_DIR = ['.kovo', 'runs']
const RUN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const REDACTED = '[redacted]'
const EXPORT_FILES = Object.freeze(/** @type {const} */ (['report.md', 'findings.json', 'findings.sarif', 'run.json']))
const EXPORT_SCHEMA = 'kovo.run-export/v1'

/**
 * @typedef {{ id: string, severity: string, status: string }} ReportableRef one SARIF headline result
 *   (`sarifReportableFindings` in runs.mjs)
 * @typedef {{ kind: 'flag', repo: string } | { kind: 'auto' }} RepoChoice `flag`: `--repo <path>` names the repo
 * @typedef {{ home: string, cwd: string, nowMs: number, runData: any, sarifContent: string,
 *   reportable: ReportableRef[], repo: RepoChoice, endedAt: string | null, dashboardUrl: string,
 *   reproductions: import('./report-steps.mjs').ReproductionsRead,
 *   live: import('./live-verified.mjs').LiveVerifiedRead }} RunExportInput
 *   `endedAt` is when the CLI saw the run reach a terminal status (the server keeps no end time), else null
 * @typedef {{ kind: 'written', dir: string, report: string, files: string[] }
 *   | { kind: 'skipped', reason: string }} RunExportResult
 */

/**
 * Write the readable copy of one run into its app's repo, or say why there is no local repo to write to.
 * @param {RunExportInput} input @returns {Promise<RunExportResult>}
 */
export async function exportRunToRepo(input) {
  const target = await folderOf(input)
  if (target.kind === 'skipped') return target
  const { repo, dir } = target
  const files = buildFiles(input, repo)
  ensureLabGitignore(repo)
  for (const [name, text] of Object.entries(files)) writeFileDurable(join(dir, name), text, 0o600)
  return { kind: 'written', dir, report: join(dir, 'report.md'), files: Object.keys(files) }
}

/** @typedef {Pick<RunExportInput, 'home' | 'cwd' | 'nowMs' | 'runData' | 'repo'>} RunPlace what says where the copy of a run belongs */

/**
 * The readable copy that an earlier answer has written, as {@link exportRunToRepo} named it.
 * @param {RunPlace} input @returns {Promise<RunExportResult>}
 */
export async function exportedRun(input) {
  const target = await folderOf(input)
  if (target.kind === 'skipped') return target
  const { dir } = target
  const files = EXPORT_FILES.filter(name => existsSync(join(dir, name)))
  if (files.includes('report.md')) return { kind: 'written', dir, report: join(dir, 'report.md'), files }
  const command = kovoCommand(['runs', 'export', input.runData.run.id])
  return { kind: 'skipped', reason: `This run ended before, and there is no copy of its report. \`${command}\` writes one.` }
}

/** @param {RunPlace} input @returns {Promise<{ kind: 'folder', repo: string, dir: string } | { kind: 'skipped', reason: string }>} */
async function folderOf(input) {
  const run = input.runData?.run ?? {}
  if (!RUN_ID_RE.test(String(run.id ?? ''))) return { kind: 'skipped', reason: 'The server returned no valid run id.' }
  const target = await resolveRepo(input, String(run.projectId ?? ''))
  return target.kind === 'skipped' ? target : { kind: 'folder', repo: target.repo, dir: join(target.repo, ...RUNS_DIR, run.id) }
}

/**
 * The local repo the run's project was booted from: `--repo` wins; otherwise the setup app or the current git repo,
 * when the lab Kovo booted there registered this run's project. URL apps and unmatched projects are skipped.
 * @param {RunPlace} input @param {string} projectId
 * @returns {Promise<{ kind: 'repo', repo: string } | { kind: 'skipped', reason: string }>}
 */
async function resolveRepo(input, projectId) {
  if (input.repo.kind === 'flag') {
    const repo = resolve(input.cwd, input.repo.repo)
    return isDir(repo) ? { kind: 'repo', repo } : { kind: 'skipped', reason: `--repo ${repo} is not a directory.` }
  }
  const state = loadSetupState(input.home, input.nowMs)
  const candidates = []
  if (state.app !== null && state.app.kind !== 'url') candidates.push(state.app.path)
  const gitRepo = await gitTopLevel({ cwd: input.cwd })
  if (gitRepo !== null) candidates.push(knownFolder(input.home, appFolders(state), gitRepo))
  const booted = candidates.find(repo => isLabOf(input, repo, projectId) && isDir(repo))
  if (booted !== undefined) return { kind: 'repo', repo: booted }
  const why = state.app?.kind === 'url'
    ? 'The app is a running URL, so there is no local repo to write results into.'
    : 'No local repo Kovo booted is linked to this run\'s project.'
  return { kind: 'skipped', reason: `${why} Pass --repo <path> to \`kovo runs export\` to write them into a repo.` }
}

/** Whether the lab Kovo booted from this repo registered the project. @param {RunPlace} input @param {string} repo @param {string} projectId */
const isLabOf = ({ home, nowMs }, repo, projectId) =>
  labProjectId(loadSetupState(home, nowMs), repo) === projectId || readLabRecord(home, labProjectName(repo))?.projectId === projectId

/**
 * What of the app the lab leaves out, as `.kovo/lab.json` lists it, and what the last boot said of its data (`database`, null:
 * nothing to say). What the run itself says of private copies counts before that: copies may have been turned on or off since.
 * @param {RunExportInput} input @param {string} repo @param {string} projectId @param {LabCopies} copies
 * @returns {({ kind: 'listed', services: import('./lab-repo-config.mjs').NotCovered[] } | { kind: 'unread', reason: string })
 *   & { database: string | null, isLab: boolean }} `isLab`: Kovo booted the app that was tested from this folder
 */
function leftOut(input, repo, projectId, copies) {
  // `--repo` can name the folder of an app that was tested somewhere else.
  if (!isLabOf(input, repo, projectId)) return { kind: 'listed', services: [], database: null, isLab: false }
  const saysItself = ['used', 'lost', 'refused', 'not_asked'].includes(copies.kind)
  const more = {
    database: saysItself ? null : databaseGap(readLabRecord(input.home, labProjectName(repo))?.database),
    isLab: true,
  }
  const manifest = readLabManifest(repo)
  return manifest.kind === 'invalid'
    ? { kind: 'unread', reason: manifest.reason, ...more }
    : { kind: 'listed', services: manifest.notCovered, ...more }
}

function isDir(path) {
  return existsSync(path) && statSync(path).isDirectory()
}

/**
 * The four files, every one redacted. @param {RunExportInput} input @param {string} repo
 * @returns {Record<typeof EXPORT_FILES[number], string>}
 */
function buildFiles(input, repo) {
  const data = input.runData
  const run = data.run
  const reportableIds = new Map(input.reportable.map(r => [r.id, r]))
  const { live } = input
  const findings = (Array.isArray(data.findings) ? data.findings : [])
    .filter(f => isListedFinding(f) && findingProjection(f).disposition !== 'suppressed')
    .map(f => {
      const detail = findingDetail(f, data, run.id, reproductionOf(input.reproductions, f.id))
      const reportable = reportableIds.has(f.id)
      return { ...detail, level: reportable && detail.disposition === 'confirmed' ? 'tier_1_proved' : null, reportable }
    })
    .sort((a, b) => Number(b.reportable) - Number(a.reportable) || rank(b.severity) - rank(a.severity))
  const copies = labCopiesOf(data)
  const gaps = leftOut(input, repo, String(run.projectId ?? ''), copies)
  const coverage = scanCoverage(input.home, data)
  const unfinished = unfinishedChecks(data)
  const browserStarts = browserStartsOf(data)
  const runInfo = redactDeep({
    schema: EXPORT_SCHEMA,
    id: run.id,
    app: { repo, projectId: run.projectId ?? null, project: data.project?.name ?? null },
    goal: run.goal ?? null,
    status: run.status ?? null,
    phase: run.phase ?? null,
    startedAt: isoOrNull(run.createdAt),
    endedAt: input.endedAt,
    exportedAt: new Date(input.nowMs).toISOString(),
    budgetUsd: run.budgetUsd ?? null,
    spentUsd: run.spentUsd ?? run.costUsd ?? null,
    judgingUsd: run.judgingUsd ?? null,
    dashboardUrl: input.dashboardUrl,
    notCovered: gaps.kind === 'listed' ? gaps.services : null,
    unfinishedChecks: unfinished.account,
    browserStarts,
    addresses: coverage.kind === 'recorded' ? { covers: coverage.covers, notCovered: coverage.notCovered } : null,
  })
  const verified = findings.filter(f => f.reportable)
  const seenLive = live.kind === 'given' ? live.findings.map(f => ({ ...f, reportable: false })) : []
  const findingsDoc = redactDeep({
    schema: EXPORT_SCHEMA,
    runId: run.id,
    levels: levelCounts(verified, live),
    findings: [...verified, ...seenLive, ...findings.filter(f => !f.reportable)],
  })
  return {
    'report.md': redactText(
      reportMarkdown(runInfo, findings, routeSurface(data), gaps, {
        notices: [browserStartsNote(browserStarts), ...unfinished.lines].filter(Boolean),
        copies: copyLines(copies, gaps).map(line => `${line}${standstillText(data.labStandstill)}`),
        reproductions: input.reproductions,
        live,
      }),
      { max: Number.POSITIVE_INFINITY },
    ),
    'findings.json': `${JSON.stringify(findingsDoc, null, 2)}\n`,
    'findings.sarif': `${JSON.stringify(redactDeep(sarifWithoutSource(input.sarifContent), sarifText), null, 2)}\n`,
    'run.json': `${JSON.stringify(runInfo, null, 2)}\n`,
  }
}

/** Each level by name, with how many findings it has: a null `count` is "the server did not say", never none. */
function levelCounts(verified, live) {
  const unread = live.kind === 'not_given' ? { notGiven: live.reason } : {}
  return {
    tier_1_proved: { name: LEVEL_NAMES.tier_1_proved, count: verified.filter(f => f.level === 'tier_1_proved').length },
    tier_2_live_verified: { name: LIVE_VERIFIED, count: liveVerifiedCount(live), meaning: LIVE_VERIFIED_MEANS, ...unread },
    tier_3_source_evidenced: {
      name: LEVEL_NAMES.tier_3_source_evidenced, count: live.kind === 'given' ? live.sourceOnly : null, ...unread,
    },
  }
}

const rank = sev => SEVERITY_RANK[sev] ?? SEVERITY_RANK.medium

function isoOrNull(ms) {
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null
}

const redactProse = text => redactText(text, { max: Number.POSITIVE_INFINITY })

/**
 * A SARIF log without the source lines it quotes: older servers send a `snippet` in a region, and SARIF has that field nowhere else.
 * @param {string} sarifContent
 */
export function sarifWithoutSource(sarifContent) {
  try {
    return JSON.parse(sarifContent, (key, value) => (key === 'snippet' ? undefined : value))
  } catch {
    throw new CliError('The SARIF export is not valid JSON.')
  }
}

/** A hash alone is kept; anything else in a field for fingerprints is text like any other. @param {string} text */
const redactFingerprint = text => (/^[0-9a-f]{64}$/.test(text) ? text : redactProse(text))

/** The text that a fix of a SARIF inserts is applied, so it is code. @param {string[]} path */
function sarifText(path) {
  if (path.slice(-2).join('.') === 'insertedContent.text') return redactCode
  const [runs, results, field] = path
  const isFingerprint = path.length === 4 && runs === 'runs' && results === 'results'
    && (field === 'fingerprints' || field === 'partialFingerprints')
  return isFingerprint ? redactFingerprint : redactProse
}

/**
 * Deep copy with every string redacted and every credential-named key's value replaced (no item or depth caps).
 * @param {any} value @param {(path: string[]) => (text: string) => string} redactorAt what redacts the string at this path
 * @param {string[]} path the keys that lead to `value`; a list adds none
 */
function redactDeep(value, redactorAt = () => redactProse, path = []) {
  if (typeof value === 'string') return redactorAt(path)(value)
  if (Array.isArray(value)) return value.map(item => redactDeep(item, redactorAt, path))
  if (value && typeof value === 'object') {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      const isSecret = isSensitiveName(key) && val !== null && val !== '' && typeof val !== 'boolean'
      out[key] = isSecret ? REDACTED : redactDeep(val, redactorAt, [...path, key])
    }
    return out
  }
  return value
}

/** @param {ReturnType<typeof leftOut>} gaps @param {import('./scan-scope.mjs').LeftOutAddress[]} addresses @returns {string[]} */
function gapLines(gaps, addresses) {
  const unread = gaps.kind === 'unread' ? ['', `Kovo could not read which services the lab leaves out: ${gaps.reason}`] : []
  const left = gaps.kind === 'listed' && gaps.services.length > 0
    ? [
        '', 'The lab does not have these services of the app, so this scan says nothing about the code that needs them:', '',
        ...gaps.services.map(({ name, why }) => `- ${name} (${why})`),
      ]
    : []
  const data = gaps.database === null ? [] : ['', gaps.database]
  const elsewhere = addresses.length > 0
    ? [
        '', 'The project has these addresses too, but the scan did not cover them, so it says nothing about what is there:', '',
        ...addresses.map(({ origin, reason }) => `- ${origin} (${reason})`),
      ]
    : []
  const all = [...left, ...elsewhere, ...data]
  return [...unread, ...(all.length > 0 ? ['', '## Not tested', ...all] : [])]
}

/** @param {RouteSurface} surface */
function routeLines(surface) {
  if (surface.kind === 'not_recorded') return ['Routes: this report does not record which routes Kovo found.']
  return [
    `Routes: Kovo found ${surface.found}, sent requests to ${surface.requested}, and ran a proof on ${surface.proved}.`,
    'This is what Kovo found, not a count of every route in the app.',
  ]
}

/** The two levels in numbers. Findings verified in the source alone are proved by no run, so they count apart. */
function countLines(reportable, live) {
  const proved = reportable.filter(f => f.level === 'tier_1_proved')
  const inWords = found => Object.keys(SEVERITY_RANK).reverse()
    .map(sev => `${found.filter(f => f.severity === sev).length} ${sev}`).join(', ')
  const advisories = reportable.filter(f => f.level !== 'tier_1_proved')
  return [
    `- **${LEVEL_NAMES.tier_1_proved}:** ${proved.length} (${inWords(proved)})`,
    ...(advisories.length > 0 ? [`- **Verified statically:** ${advisories.length} (${inWords(advisories)})`] : []),
    `- **${LIVE_VERIFIED}:** ${liveVerifiedCount(live) ?? 'not known'}`,
  ]
}

/** What a report without a section for either level says. @param {import('./live-verified.mjs').LiveVerifiedRead} live */
function emptyLines(verified, live, runUrl) {
  const count = liveVerifiedCount(live)
  if (live.kind === 'not_given' && count !== 0) {
    const what = count === null
      ? `This Kovo server did not say whether it has findings of ${LIVE_VERIFIED}, so this report may lack some.`
      : `Kovo has ${count} finding(s) of ${LIVE_VERIFIED}, but the server did not list them for this report.`
    return ['', `${what} See the dashboard: ${runUrl}`]
  }
  return verified + (count ?? 0) === 0 ? ['', 'Kovo verified no findings in this run.'] : []
}

/**
 * @param {any} runInfo @param {any[]} findings @param {RouteSurface} surface @param {ReturnType<typeof leftOut>} gaps
 * @param {{ notices: string[], copies: string[], reproductions: import('./report-steps.mjs').ReproductionsRead,
 *   live: import('./live-verified.mjs').LiveVerifiedRead }} given
 */
function reportMarkdown(runInfo, findings, surface, gaps, { notices, copies, reproductions, live }) {
  const { addresses } = runInfo
  const reportable = findings.filter(f => f.reportable)
  const money = v => (typeof v === 'number' ? `$${v.toFixed(2)}` : 'unknown')
  const costSplit = ({ spentUsd, judgingUsd }) =>
    typeof spentUsd === 'number' && typeof judgingUsd === 'number'
      ? ` (${money(spentUsd - judgingUsd)} main part, ${money(judgingUsd)} judging)`
      : ''
  const lines = [
    `# Kovo scan report: ${runInfo.app.project ?? runInfo.id}`,
    '',
    `- **Run:** \`${runInfo.id}\` (${runInfo.status ?? 'unknown'})`,
    `- **Started:** ${runInfo.startedAt ?? 'unknown'}${runInfo.endedAt ? ` · **Ended:** ${runInfo.endedAt}` : ''}`,
    `- **Spend:** ${money(runInfo.spentUsd)} of ${money(runInfo.budgetUsd)} budget${costSplit(runInfo)}`,
    ...countLines(reportable, live),
    ...(addresses === null ? [] : [`- **Addresses covered:** ${addresses.covers.join(', ')}`]),
    `- **Dashboard:** ${runInfo.dashboardUrl}`,
    '',
    ...notices.flatMap(line => [line, '']),
    ...routeLines(surface),
    ...copies.flatMap(line => ['', line]),
    '',
    'Full evidence (raw requests, responses and agent transcripts) stays in the Kovo server; open the dashboard link.',
  ]
  const leads = findings.length - reportable.length
  if (leads > 0) {
    lines.push('', `${leads} unverified lead(s) Kovo did not confirm are listed in findings.json (\`reportable: false\`, \`level: null\`).`)
  }
  lines.push(...emptyLines(reportable.length, live, runInfo.dashboardUrl))
  if (live.kind === 'given' && live.sourceOnly > 0) {
    lines.push('', `${LEVEL_NAMES.tier_3_source_evidenced}: ${live.sourceOnly} finding(s) rest on the source code alone; `
      + `Kovo did not see them on the running app. See the dashboard: ${runInfo.dashboardUrl}`)
  }
  lines.push(...gapLines(gaps, addresses?.notCovered ?? []))
  reportable.forEach((f, i) => lines.push('', ...findingSection(f, i + 1, reproductions, runInfo.dashboardUrl)))
  if (live.kind === 'given' && live.findings.length > 0) {
    lines.push('', `## ${LIVE_VERIFIED} (${live.findings.length})`, '', LIVE_VERIFIED_MEANS)
    live.findings.forEach((f, i) => lines.push('', ...liveVerifiedSection(f, reportable.length + i + 1, runInfo.dashboardUrl)))
  }
  if (surface.kind === 'recorded' && surface.notRequested.length > 0) {
    lines.push('', `## Found but not requested (${surface.notRequested.length})`, '', ...surface.notRequested.map(name => `- ${name}`))
  }
  return `${lines.join('\n')}\n`
}

/** The places in the source a finding carries, each as an editor opens it, and how many more it has. */
const sourceLines = f => [
  ...f.codeLocations.map(({ file, startLine, label }) => `- **Source:** \`${file}:${startLine}\`${label ? ` (${label})` : ''}`),
  omittedPlacesLine(f),
].filter(line => line !== null)

function findingSection(f, n, reproductions, runUrl) {
  const kind = f.disposition === 'advisory' ? 'verified statically (not runtime-confirmed)' : 'confirmed at runtime'
  const proof = f.proof ?? {}
  const proofLines = [
    f.verification ? `How it was verified: ${f.verification}` : null,
    proof.lastReplay ? `Last replay: ${proof.lastReplay.verdict ?? 'unknown'}` : null,
    proof.oracle ? `Oracle ${proof.oracle.rule ?? proof.oracle.vulnClass ?? 'receipt'}${proof.oracle.reason ? `: ${proof.oracle.reason}` : ''}` : null,
  ].filter(Boolean)
  const out = [
    `## ${n}. ${f.title}`,
    '',
    ...sourceLines(f),
    `- **Severity:** ${String(f.severity).toUpperCase()}${f.cwe ? ` · ${f.cwe}` : ''}`,
    `- **Route:** ${f.endpoint ? `\`${f.endpoint}\`` : f.origin ?? 'unknown'}`,
    `- **Status:** ${kind}`,
    `- **Finding id:** \`${f.id}\``,
    '',
    '### Proof',
    '',
    f.reason || 'No summary recorded.',
  ]
  if (proofLines.length) out.push('', ...proofLines.map(l => `- ${l}`))
  out.push('', '### How to reproduce', '', ...reproduceLines(reproductions, f, runUrl))
  if (f.remediation) out.push('', '### Fix', '', f.remediation)
  return out
}

/** The same content as `findingSection`, one heading deeper. @param {import('./live-verified.mjs').LiveVerifiedFinding} f */
function liveVerifiedSection(f, n, runUrl) {
  const read = f.reproduction === null
    ? { kind: 'not_given', reason: 'It is older than this command.' }
    : { kind: 'given', found: [{ findingId: f.id, reproduction: f.reproduction, note: null }] }
  const out = [
    `### ${n}. ${f.title}`,
    '',
    ...sourceLines(f),
    `- **Class:** ${[f.category, f.cwe].filter(Boolean).join(' · ') || 'unknown'}`,
    `- **Route:** \`${f.endpoint}\``,
    '- **Status:** seen on the running app and judged, not proven',
    `- **Finding id:** \`${f.id}\``,
    '',
    '#### Why it was judged a fault',
    '',
    f.reason ?? 'The server gave no reason. The source lines above hold the restriction.',
  ]
  if (f.counterevidence) out.push('', `The best case for the app: ${f.counterevidence}`)
  out.push('', '#### How to reproduce', '', ...reproduceLines(read, f, runUrl))
  if (f.remediation) out.push('', '#### Fix', '', f.remediation)
  return out
}
