// Readable scan results in the user's repo: after a scan, Kovo writes `<repo>/.kovo/runs/<run-id>/` (gitignored
// through `.kovo/.gitignore`) with
//
//   report.md       summary + one section per reportable finding (title, severity, source, route, proof, the steps to repeat it)
//                   + the routes Kovo found and never sent a request to, and whether the scan had private copies of the lab
//   findings.json   every listed finding as `findingDetail` projects it (stable field names, `reportable` flag)
//   findings.sarif  the server's own SARIF 2.1.0 export (the same log `kovo scan` gates CI on), redacted
//   run.json        id, app, start/end, budget, spend, status, and what of the app the lab leaves out (`notCovered`)
//
// Full evidence (raw exchanges, transcripts) stays in the server. Every file passes the CLI redactor, so no
// credential, cookie or auth header reaches the repo. Each file is written through tmp + fsync + rename.
import { existsSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { appFolders, knownFolder } from './app-folder.mjs'
import { gitTopLevel } from './app-pick.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { SEVERITY_RANK, findingDetail, findingProjection, isListedFinding, isSensitiveName, redactText } from './fix-prompt.mjs'
import { labProjectName, readLabRecord } from './lab-boot.mjs'
import { databaseGap } from './lab-database.mjs'
import { ensureLabGitignore, readLabManifest } from './lab-repo-config.mjs'
import { reproduceLines, reproductionOf } from './report-steps.mjs'
import { loadSetupState, labProjectId } from './setup-state.mjs'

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
 * @typedef {{ kind: 'used', copies: number, refusals: string[] } | { kind: 'refused', refusals: string[] } | { kind: 'not_asked' }
 *   | { kind: 'not_offered' } | { kind: 'not_recorded' }} LabCopies what the run got of private copies of its lab
 *   (`src/server/app/rpc/run-lab-copies.ts`). `not_recorded`: an older server, which does not say
 */

/** @param {any} runData @returns {LabCopies} */
function labCopiesOf(runData) {
  const { kind, copies, refusals } = runData?.labCopies ?? {}
  // One line in the report: a reason never opens a line of its own.
  const reasons = Array.isArray(refusals) ? refusals.map(reason => String(reason).replace(/\s+/g, ' ')) : []
  if (kind === 'used' && Number.isSafeInteger(copies) && copies > 0) return { kind, copies, refusals: reasons }
  if (kind === 'refused' && reasons.length > 0) return { kind, refusals: reasons }
  return kind === 'not_asked' || kind === 'not_offered' ? { kind } : { kind: 'not_recorded' }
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

/** Repo-relative directory holding one subdirectory per exported run. */
const RUNS_DIR = ['.kovo', 'runs']
const RUN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const REDACTED = '[redacted]'
const EXPORT_SCHEMA = 'kovo.run-export/v1'

/**
 * @typedef {{ id: string, severity: string, status: string }} ReportableRef one SARIF headline result
 *   (`sarifReportableFindings` in runs.mjs)
 * @typedef {{ kind: 'flag', repo: string } | { kind: 'auto' }} RepoChoice `flag`: `--repo <path>` names the repo
 * @typedef {{ home: string, cwd: string, nowMs: number, runData: any, sarifContent: string,
 *   reportable: ReportableRef[], repo: RepoChoice, endedAt: string | null, dashboardUrl: string,
 *   reproductions: import('./report-steps.mjs').ReproductionsRead }} RunExportInput
 *   `endedAt` is when the CLI saw the run reach a terminal status (the server keeps no end time), else null
 * @typedef {{ kind: 'written', dir: string, report: string, files: string[] }
 *   | { kind: 'skipped', reason: string }} RunExportResult
 */

/**
 * Write the readable copy of one run into its app's repo, or say why there is no local repo to write to.
 * @param {RunExportInput} input @returns {Promise<RunExportResult>}
 */
export async function exportRunToRepo(input) {
  const run = input.runData?.run ?? {}
  if (!RUN_ID_RE.test(String(run.id ?? ''))) return { kind: 'skipped', reason: 'The server returned no valid run id.' }
  const target = await resolveRepo(input, String(run.projectId ?? ''))
  if (target.kind === 'skipped') return target
  const files = buildFiles(input, target.repo)
  ensureLabGitignore(target.repo)
  const dir = join(target.repo, ...RUNS_DIR, run.id)
  for (const [name, text] of Object.entries(files)) writeFileDurable(join(dir, name), text, 0o600)
  return { kind: 'written', dir, report: join(dir, 'report.md'), files: Object.keys(files) }
}

/**
 * The local repo the run's project was booted from: `--repo` wins; otherwise the setup app or the current git repo,
 * when the lab Kovo booted there registered this run's project. URL apps and unmatched projects are skipped.
 * @param {RunExportInput} input @param {string} projectId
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

/** Whether the lab Kovo booted from this repo registered the project. @param {RunExportInput} input @param {string} repo @param {string} projectId */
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
  const saysItself = ['used', 'refused', 'not_asked'].includes(copies.kind)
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
 * @returns {Record<'report.md' | 'findings.json' | 'findings.sarif' | 'run.json', string>}
 */
function buildFiles(input, repo) {
  const data = input.runData
  const run = data.run
  const reportableIds = new Map(input.reportable.map(r => [r.id, r]))
  const findings = (Array.isArray(data.findings) ? data.findings : [])
    .filter(f => isListedFinding(f) && findingProjection(f).disposition !== 'suppressed')
    .map(f => ({ ...findingDetail(f, data, run.id, reproductionOf(input.reproductions, f.id)), reportable: reportableIds.has(f.id) }))
    .sort((a, b) => Number(b.reportable) - Number(a.reportable) || rank(b.severity) - rank(a.severity))
  const copies = labCopiesOf(data)
  const gaps = leftOut(input, repo, String(run.projectId ?? ''), copies)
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
    dashboardUrl: input.dashboardUrl,
    notCovered: gaps.kind === 'listed' ? gaps.services : null,
  })
  const findingsDoc = redactDeep({ schema: EXPORT_SCHEMA, runId: run.id, findings })
  return {
    'report.md': redactText(
      reportMarkdown(runInfo, findings, routeSurface(data), gaps, {
        copies: copyLines(copies, gaps),
        reproductions: input.reproductions,
      }),
      { max: Number.POSITIVE_INFINITY },
    ),
    'findings.json': `${JSON.stringify(findingsDoc, null, 2)}\n`,
    'findings.sarif': `${JSON.stringify(redactDeep(JSON.parse(input.sarifContent)), null, 2)}\n`,
    'run.json': `${JSON.stringify(runInfo, null, 2)}\n`,
  }
}

const rank = sev => SEVERITY_RANK[sev] ?? SEVERITY_RANK.medium

function isoOrNull(ms) {
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null
}

/** Deep copy with every string redacted and every credential-named key's value replaced (no item or depth caps). */
function redactDeep(value) {
  if (typeof value === 'string') return redactText(value, { max: Number.POSITIVE_INFINITY })
  if (Array.isArray(value)) return value.map(redactDeep)
  if (value && typeof value === 'object') {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      out[key] = isSensitiveName(key) && val !== null && val !== '' && typeof val !== 'boolean' ? REDACTED : redactDeep(val)
    }
    return out
  }
  return value
}

/** @param {ReturnType<typeof leftOut>} gaps @returns {string[]} */
function gapLines(gaps) {
  const unread = gaps.kind === 'unread' ? ['', `Kovo could not read which services the lab leaves out: ${gaps.reason}`] : []
  const left = gaps.kind === 'listed' && gaps.services.length > 0
    ? [
        '', 'The lab does not have these services of the app, so this scan says nothing about the code that needs them:', '',
        ...gaps.services.map(({ name, why }) => `- ${name} (${why})`),
      ]
    : []
  const data = gaps.database === null ? [] : ['', gaps.database]
  return [...unread, ...(left.length + data.length > 0 ? ['', '## Not tested', ...left, ...data] : [])]
}

/** @param {RouteSurface} surface */
function routeLines(surface) {
  if (surface.kind === 'not_recorded') return ['Routes: this report does not record which routes Kovo found.']
  return [
    `Routes: Kovo found ${surface.found}, sent requests to ${surface.requested}, and ran a proof on ${surface.proved}.`,
    'This is what Kovo found, not a count of every route in the app.',
  ]
}

/**
 * @param {any} runInfo @param {any[]} findings @param {RouteSurface} surface @param {ReturnType<typeof leftOut>} gaps
 * @param {{ copies: string[], reproductions: import('./report-steps.mjs').ReproductionsRead }} given
 */
function reportMarkdown(runInfo, findings, surface, gaps, { copies, reproductions }) {
  const reportable = findings.filter(f => f.reportable)
  const counts = Object.keys(SEVERITY_RANK).reverse().map(sev => `${reportable.filter(f => f.severity === sev).length} ${sev}`)
  const money = v => (typeof v === 'number' ? `$${v.toFixed(2)}` : 'unknown')
  const lines = [
    `# Kovo scan report: ${runInfo.app.project ?? runInfo.id}`,
    '',
    `- **Run:** \`${runInfo.id}\` (${runInfo.status ?? 'unknown'})`,
    `- **Started:** ${runInfo.startedAt ?? 'unknown'}${runInfo.endedAt ? ` · **Ended:** ${runInfo.endedAt}` : ''}`,
    `- **Spend:** ${money(runInfo.spentUsd)} of ${money(runInfo.budgetUsd)} budget`,
    `- **Verified findings:** ${reportable.length} (${counts.join(', ')})`,
    `- **Dashboard:** ${runInfo.dashboardUrl}`,
    '',
    ...routeLines(surface),
    ...copies.flatMap(line => ['', line]),
    '',
    'Full evidence (raw requests, responses and agent transcripts) stays in the Kovo server; open the dashboard link.',
  ]
  const leads = findings.length - reportable.length
  if (leads > 0) lines.push('', `${leads} unverified lead(s) Kovo did not confirm are listed in findings.json (\`reportable: false\`).`)
  if (reportable.length === 0) lines.push('', 'Kovo verified no findings in this run.')
  lines.push(...gapLines(gaps))
  reportable.forEach((f, i) => lines.push('', ...findingSection(f, i + 1, reproductions, runInfo.dashboardUrl)))
  if (surface.kind === 'recorded' && surface.notRequested.length > 0) {
    lines.push('', `## Found but not requested (${surface.notRequested.length})`, '', ...surface.notRequested.map(name => `- ${name}`))
  }
  return `${lines.join('\n')}\n`
}

/** The places in the source a finding carries, each as an editor opens it. */
const sourceLines = f => f.codeLocations.map(({ file, startLine, label }) =>
  `- **Source:** \`${file}:${startLine}\`${label ? ` (${label})` : ''}`)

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
