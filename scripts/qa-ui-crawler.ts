import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import type { Browser, BrowserContext } from '@playwright/test'
import {
  applyTheme,
  attachRuntimeRecorder,
  auditCurrentState,
  ensureBuilt,
  startSeededKovoServer,
  verifyInputStability,
} from './qa-ui-crawler-browser.ts'
import { parseCliArgs, scopeSelected, shouldFailRun } from './qa-ui-crawler-checks.ts'
import { seedStressFixture } from './qa-ui-crawler-seed.ts'
import type {
  CrawlerCliOptions,
  CrawlerReport,
  InputStabilityResult,
  QaViolation,
  StateAuditResult,
  ThemeMode,
  ViewportSpec,
} from './qa-ui-crawler-types.ts'
export type * from './qa-ui-crawler-types.ts'
export {
  HORIZONTAL_OVERFLOW_TOLERANCE_PX,
  MIN_CONTROL_HEIGHT_PX,
  MIN_CONTROL_HEIGHT_TOLERANCE_PX,
  SIBLING_OVERLAP_TOLERANCE_PX,
  VERTICAL_CLIP_TOLERANCE_PX,
  VIEWPORT_BOUNDS_TOLERANCE_PX,
  classifyGeometrySnapshot,
  classifyInputStability,
  classifyRuntimeEvents,
  detectBrokenCopyTokens,
  isBenignAbortedStream,
  isScrollableOverflow,
  parseCliArgs,
  parseViewportToken,
  rectsOverlap,
  scopeSelected,
  shouldFailRun,
} from './qa-ui-crawler-checks.ts'
export { seedStressFixture } from './qa-ui-crawler-seed.ts'
export type { SeededFixtureIds } from './qa-ui-crawler-seed.ts'

// ============================================================================
// Server Boot & Playwright Loader (dynamic import so unit tests stay zero-PW)
// ============================================================================

const SYSTEM_CHROMIUM_CANDIDATES = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

interface PlaywrightModule {
  chromium: {
    executablePath(): string
    launch(options?: { headless?: boolean; executablePath?: string; args?: string[] }): Promise<Browser>
  }
}

async function loadPlaywright(): Promise<{ pw: PlaywrightModule; executablePath: string }> {
  let pw: PlaywrightModule | null = null
  for (const modName of ['@playwright/test', 'playwright-core', 'playwright'] as const) {
    try {
      const loaded = (await import(modName)) as Partial<PlaywrightModule>
      if (loaded.chromium && typeof loaded.chromium.launch === 'function') {
        pw = loaded as PlaywrightModule
        break
      }
    } catch {
      // Try next package
    }
  }
  if (!pw) {
    throw new Error('Playwright is not installed. Install @playwright/test to run scripts/qa-ui-crawler.ts.')
  }

  const bundled = (() => {
    try {
      return pw.chromium.executablePath()
    } catch {
      return ''
    }
  })()
  if (bundled && existsSync(bundled)) {
    return { pw, executablePath: bundled }
  }
  for (const candidate of SYSTEM_CHROMIUM_CANDIDATES) {
    if (existsSync(candidate)) {
      return { pw, executablePath: candidate }
    }
  }
  throw new Error('Chromium binary unavailable in Playwright cache or system paths.')
}


async function runCrawler(options: CrawlerCliOptions): Promise<CrawlerReport> {
  ensureBuilt()
  const { pw, executablePath } = await loadPlaywright()
  await mkdir(options.outDir, { recursive: true })

  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-qa-crawler-db-'))
  const fixture = seedStressFixture(dataDir)
  const server = await startSeededKovoServer(dataDir)

  let browser: Browser | undefined
  let context: BrowserContext | undefined
  const states: StateAuditResult[] = []
  const inputStability: InputStabilityResult[] = []
  const allViolations: QaViolation[] = []

  try {
    browser = await pw.chromium.launch({
      headless: true,
      executablePath,
      args: ['--no-sandbox'],
    })

    context = await browser.newContext({
      viewport: {
        width: options.viewports[0]!.width,
        height: options.viewports[0]!.height,
      },
    })
    const page = await context.newPage()
    const recorder = attachRuntimeRecorder(page)

    // Bootstrap single-use local session once for the browser context
    await page.goto(`${server.origin}/?bootstrap=${encodeURIComponent(server.bootstrapSecret)}`, {
      waitUntil: 'domcontentloaded',
    })
    await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
    recorder.drain() // Discard any pre-hydration noise

    const recordState = (res: StateAuditResult) => {
      states.push(res)
      allViolations.push(...res.violations)
    }

    const recordSmokeError = (stateId: string, viewport: ViewportSpec, theme: ThemeMode, err: unknown) => {
      const v: QaViolation = {
        severity: 'error',
        rule: 'smoke-navigation',
        message: `Navigation/interaction failed in "${stateId}": ${err instanceof Error ? err.message : String(err)}`,
        stateId,
        route: page.url(),
        viewport: viewport.label,
        theme,
        scrollTop: 0,
      }
      allViolations.push(v)
      states.push({
        stateId,
        route: page.url(),
        viewport: viewport.label,
        theme,
        scrollPositionsChecked: [],
        violations: [v],
        screenshotPaths: [],
        durationMs: 0,
      })
    }

    const doProject = scopeSelected(options.only, 'project')
    const doModals = scopeSelected(options.only, 'modals')
    const doRun = scopeSelected(options.only, 'run')
    const doSettings = scopeSelected(options.only, 'settings')

    for (const viewport of options.viewports) {
      await page.setViewportSize({ width: viewport.width, height: viewport.height })

      for (const theme of options.themes) {
        await applyTheme(page, theme)

        // --- 1. PROJECT TABS (+ Inventory search input stability) ---
        if (doProject) {
          const projectUrl = `${server.origin}/projects/${fixture.projectId}`
          try {
            await page.goto(projectUrl, { waitUntil: 'domcontentloaded' })
            await page.getByRole('tablist', { name: 'Project sections' }).waitFor({ state: 'visible', timeout: 15_000 })
            await applyTheme(page, theme)

            const projectTabs: Array<{ id: string; tabRegex: RegExp }> = [
              { id: 'project.overview', tabRegex: /^Overview/ },
              { id: 'project.runs', tabRegex: /^Runs/ },
              { id: 'project.inventory', tabRegex: /^Inventory/ },
              { id: 'project.personas', tabRegex: /^Test Accounts/ },
              { id: 'project.sources', tabRegex: /^Source & Specs/ },
              { id: 'project.guardrails', tabRegex: /^Guardrails & Lab/ },
            ]

            for (const tab of projectTabs) {
              try {
                await page.getByRole('tab', { name: tab.tabRegex }).click()
                await delay(180)
                recordState(await auditCurrentState(page, recorder, {
                  stateId: tab.id,
                  viewport,
                  theme,
                  outDir: options.outDir,
                  captureAllScreenshots: options.screenshots,
                }))

                if (tab.id === 'project.inventory') {
                  const stability = await verifyInputStability(
                    page,
                    'input[aria-label="Search hosts"]',
                    'Inventory search hosts',
                    'billing.acme',
                    {
                      stateId: 'project.inventory',
                      route: `/projects/${fixture.projectId}?tab=inventory`,
                      viewport: viewport.label,
                      theme,
                      scrollTop: 0,
                    },
                    500,
                  )
                  inputStability.push(stability.result)
                  allViolations.push(...stability.violations)
                  // Clear search after test
                  await page.locator('input[aria-label="Search hosts"]').fill('')
                }
              } catch (err) {
                recordSmokeError(tab.id, viewport, theme, err)
              }
            }
          } catch (err) {
            recordSmokeError('project.entry', viewport, theme, err)
          }
        }

        // --- 2. MODALS (Add test account + input stability, New run) ---
        if (doModals) {
          // 2a. Add test account modal
          try {
            await page.goto(`${server.origin}/projects/${fixture.projectId}?tab=personas`, {
              waitUntil: 'domcontentloaded',
            })
            await applyTheme(page, theme)
            await page.getByRole('button', { name: 'Add test account' }).first().click()
            const personaDialog = page.getByRole('dialog')
            await personaDialog.waitFor({ state: 'visible', timeout: 10_000 })

            recordState(await auditCurrentState(page, recorder, {
              stateId: 'modal.add-test-account',
              viewport,
              theme,
              outDir: options.outDir,
              captureAllScreenshots: options.screenshots,
            }))

            const stability = await verifyInputStability(
              page,
              '[role="dialog"] input[name="roleLabel"]',
              'Add test account label',
              'QA Reviewer C',
              {
                stateId: 'modal.add-test-account',
                route: `/projects/${fixture.projectId}?tab=personas`,
                viewport: viewport.label,
                theme,
                scrollTop: 0,
              },
              500,
            )
            inputStability.push(stability.result)
            allViolations.push(...stability.violations)

            await personaDialog.getByRole('button', { name: 'Cancel', exact: true }).click()
            await personaDialog.waitFor({ state: 'hidden', timeout: 5_000 })
          } catch (err) {
            recordSmokeError('modal.add-test-account', viewport, theme, err)
          }

          // 2b. New run modal
          try {
            await page.goto(`${server.origin}/projects/${fixture.projectId}`, {
              waitUntil: 'domcontentloaded',
            })
            await applyTheme(page, theme)
            await page.getByRole('button', { name: 'New run', exact: true }).first().click()
            const newRunDialog = page.getByRole('dialog')
            await newRunDialog.waitFor({ state: 'visible', timeout: 10_000 })

            recordState(await auditCurrentState(page, recorder, {
              stateId: 'modal.new-run',
              viewport,
              theme,
              outDir: options.outDir,
              captureAllScreenshots: options.screenshots,
            }))

            await newRunDialog.getByRole('button', { name: 'Cancel', exact: true }).click()
            await newRunDialog.waitFor({ state: 'hidden', timeout: 5_000 })
          } catch (err) {
            recordSmokeError('modal.new-run', viewport, theme, err)
          }
        }

        // --- 3. RUN VIEWS (consent, overview, workflow, queue, findings, report, Approval leases popover) ---
        if (doRun) {
          const runChecks: Array<{ stateId: string; path: string; waitText?: string }> = [
            { stateId: 'run.consent', path: `/runs/${fixture.runs.scopeReview}?view=overview`, waitText: 'Proposed scope' },
            { stateId: 'run.overview.threat-model', path: `/runs/${fixture.runs.threatModel}?view=overview` },
            { stateId: 'run.overview.fresh-zero-findings', path: `/runs/${fixture.runs.freshRunning}?view=overview` },
            { stateId: 'run.queue', path: `/runs/${fixture.runs.investigation}?view=queue` },
            { stateId: 'run.workflow', path: `/runs/${fixture.runs.investigation}?view=workflow` },
            { stateId: 'run.findings', path: `/runs/${fixture.runs.complete}?view=findings` },
            { stateId: 'run.report', path: `/runs/${fixture.runs.complete}?view=report` },
          ]

          for (const check of runChecks) {
            try {
              await page.goto(`${server.origin}${check.path}`, { waitUntil: 'domcontentloaded' })
              await applyTheme(page, theme)
              if (check.waitText) {
                await page.getByText(check.waitText).first().waitFor({ state: 'visible', timeout: 10_000 })
              } else {
                await page.locator('main[aria-label="Run"]').waitFor({ state: 'visible', timeout: 10_000 })
              }
              recordState(await auditCurrentState(page, recorder, {
                stateId: check.stateId,
                viewport,
                theme,
                outDir: options.outDir,
                captureAllScreenshots: options.screenshots,
              }))
            } catch (err) {
              recordSmokeError(check.stateId, viewport, theme, err)
            }
          }

          // Approval leases popover on the Investigation run (which has 2 active leases)
          try {
            await page.goto(`${server.origin}/runs/${fixture.runs.investigation}?view=queue`, {
              waitUntil: 'domcontentloaded',
            })
            await applyTheme(page, theme)
            await page.locator('main[aria-label="Run"]').waitFor({ state: 'visible', timeout: 10_000 })

            // Open via header Leases pill if visible, otherwise via More actions menu -> Approval leases…
            const directLeasesBtn = page.locator('button[title*="approval leases" i]').first()
            if (await directLeasesBtn.isVisible().catch(() => false)) {
              await directLeasesBtn.click()
            } else {
              await page.getByRole('button', { name: 'More actions', exact: true }).click()
              await page.locator('[role="menu"] button', { hasText: /Approval leases/ }).click()
            }
            await page.getByTestId('approval-leases-list').waitFor({ state: 'visible', timeout: 10_000 })

            recordState(await auditCurrentState(page, recorder, {
              stateId: 'run.popover.approval-leases',
              viewport,
              theme,
              outDir: options.outDir,
              captureAllScreenshots: options.screenshots,
            }))
          } catch (err) {
            recordSmokeError('run.popover.approval-leases', viewport, theme, err)
          }
        }

        // --- 4. SETTINGS ---
        if (doSettings) {
          try {
            await page.goto(`${server.origin}/settings`, { waitUntil: 'domcontentloaded' })
            await applyTheme(page, theme)
            await page.getByRole('heading', { name: 'Settings', level: 1 }).waitFor({ state: 'visible', timeout: 15_000 })
            recordState(await auditCurrentState(page, recorder, {
              stateId: 'settings.main',
              viewport,
              theme,
              outDir: options.outDir,
              captureAllScreenshots: options.screenshots,
            }))
          } catch (err) {
            recordSmokeError('settings.main', viewport, theme, err)
          }
        }
      }
    }
  } finally {
    if (context) await context.close().catch(() => {})
    if (browser) await browser.close().catch(() => {})
    await server.stop().catch(() => {})
    await rm(dataDir, { recursive: true, force: true }).catch(() => {})
  }

  const byRule: Record<string, number> = {}
  let errorCount = 0
  let warnCount = 0
  for (const v of allViolations) {
    byRule[v.rule] = (byRule[v.rule] ?? 0) + 1
    if (v.severity === 'error') errorCount += 1
    else warnCount += 1
  }

  const inputChecksPassed = inputStability.filter(r => r.stable).length
  const inputChecksFailed = inputStability.length - inputChecksPassed
  const passed = !shouldFailRun(allViolations, options.failOnWarn)

  const report: CrawlerReport = {
    generatedAt: new Date().toISOString(),
    options: {
      only: options.only,
      viewports: options.viewports.map(v => v.label),
      themes: options.themes,
      outDir: options.outDir,
      failOnWarn: options.failOnWarn,
      screenshots: options.screenshots,
    },
    fixture,
    summary: {
      statesVisited: states.length,
      checksExecuted: states.reduce((acc, s) => acc + s.scrollPositionsChecked.length, 0),
      errorCount,
      warnCount,
      inputChecksPassed,
      inputChecksFailed,
      passed,
      byRule,
    },
    inputStability,
    violations: allViolations,
    states,
  }

  const reportPath = join(options.outDir, 'report.json')
  await writeFile(reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8')
  return report
}

function printHelp(): void {
  console.log([
    'Usage: node scripts/qa-ui-crawler.ts [options]',
    '',
    'Options:',
    '  --only=all|project|run|modals|settings   Selective crawl scope (default: all)',
    '  --viewports=1280x720,1440x900,1024x640   Viewports to audit (default: 1280x720,1440x900)',
    '  --themes=light,dark                      Themes to audit (default: light,dark)',
    '  --out-dir <path>                         Output directory for report.json & screenshots (default: TMPDIR/kovo-qa-ui)',
    '  --fail-on-warn                           Exit 1 on warnings in addition to errors',
    '  --screenshots                            Capture screenshots for all states (default: only on violation)',
    '  -h, --help                               Show this help',
  ].join('\n'))
}

async function main(): Promise<void> {
  const options = parseCliArgs(process.argv.slice(2))
  if (options.help) {
    printHelp()
    return
  }

  const report = await runCrawler(options)
  const { summary } = report
  const statusTag = summary.passed ? 'PASS' : 'FAIL'
  console.log(
    `[qa:ui] ${statusTag} | states=${summary.statesVisited} checks=${summary.checksExecuted} errors=${summary.errorCount} warns=${summary.warnCount} inputs=${summary.inputChecksPassed}/${summary.inputChecksPassed + summary.inputChecksFailed}`,
  )
  console.log(`[qa:ui] report: ${join(options.outDir, 'report.json')}`)

  if (report.violations.length > 0) {
    console.log('[qa:ui] violations by rule:', JSON.stringify(summary.byRule))
    for (const v of report.violations.slice(0, 25)) {
      console.log(`  - [${v.severity}] (${v.rule}) ${v.stateId} @ ${v.viewport} ${v.theme} y=${v.scrollTop}: ${v.message}`)
    }
    if (report.violations.length > 25) {
      console.log(`  ... and ${report.violations.length - 25} more (see report.json)`)
    }
  }

  if (!summary.passed) {
    process.exitCode = 1
  }
}

const isDirectEntry = Boolean(
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href,
)

if (isDirectEntry) {
  main().catch(err => {
    console.error('[qa:ui] fatal error:', err instanceof Error ? err.stack ?? err.message : String(err))
    process.exit(1)
  })
}
