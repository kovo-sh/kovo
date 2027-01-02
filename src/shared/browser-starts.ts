/**
 * Whether Kovo's browser could start during a run, and what a person reads when it could not. The server tells it from the run's own
 * events (`src/server/app/export/run-browser-starts.ts`); the run page, every report and `kovo scan` show the same `note`.
 */

/** What of the computer kept the browser from starting. */
export const BROWSER_START_CAUSES = [
  'sandbox_blocked',
  'not_installed',
  'missing_libraries',
] as const
export type BrowserStartCause = (typeof BROWSER_START_CAUSES)[number]

export type RunBrowserStarts =
  /** No such failure was recorded: the browser started, no check needed one, or the run is of an older version. */
  | { readonly kind: 'no_failure_recorded' }
  | {
      readonly kind: 'failed'
      readonly causes: readonly BrowserStartCause[]
      readonly note: string
    }

/** What `kovo doctor` says on a Linux host (`CHROMIUM_USERNS_HINT` in `packages/cli/src/runtime/chromium-userns.mjs`; a test pins it). */
export const DOCTOR_SANDBOX_HINT =
  'Run `kovo setup --json`: it writes ~/.kovo/run/enable-sandbox.sh with the scoped ' +
  '/etc/apparmor.d/kovo-chromium-userns AppArmor profile (the restriction stays on for everything else); ' +
  'run that script once as root.'

const WORDS: Readonly<Record<BrowserStartCause, { readonly why: string; readonly fix: string }>> = {
  sandbox_blocked: {
    why: 'the system blocks the sandbox it runs in',
    fix:
      '`kovo doctor` checks this and says what to do on this computer. ' +
      `Where Kovo runs directly on a Linux host, that is: ${DOCTOR_SANDBOX_HINT}`,
  },
  not_installed: {
    why: 'it is not installed where the Kovo server runs',
    fix: 'Run `npx playwright install chromium` in the folder of the Kovo server.',
  },
  missing_libraries: {
    why: 'system libraries it needs are missing',
    fix: 'Run `sudo npx playwright install-deps chromium` in the folder of the Kovo server.',
  },
}

/** The notice about a run whose browser could not start, in the order of {@link BROWSER_START_CAUSES}. */
export function browserStartsOf(found: ReadonlySet<BrowserStartCause>): RunBrowserStarts {
  const causes = BROWSER_START_CAUSES.filter(cause => found.has(cause))
  if (causes.length === 0) return { kind: 'no_failure_recorded' }
  const why = causes.map(cause => WORDS[cause].why).join(', and ')
  const note = [
    `Browser checks did not run: Kovo could not start its browser, because ${why}.`,
    'Problems that only a browser can prove, such as script injection, may be missing from the results or less certain.',
    `To repair it: ${causes.map(cause => WORDS[cause].fix).join(' ')}`,
    'Then scan again.',
  ].join(' ')
  return { kind: 'failed', causes, note }
}
