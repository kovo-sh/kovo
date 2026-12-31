// `kovo guide`: the guide a coding agent follows after the install, and its pages. They come with the CLI, so the agent reads the
// ones of this Kovo, without network. `docs/llms-install/` is their only source: the release and the installers copy it to
// `guide/` beside package.json (`scripts/cli-package-contents.mts`, install/install.sh, install/install.ps1).
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { onboardingCommand } from './setup-envelope.mjs'
import { CliError } from './util.mjs'
import { docsAddress, INSTALL_DIR } from './version.mjs'

/** The guide itself, among its pages. */
const GUIDE = 'guide'
/** A page has a lower-case name; `INVENTORY.md`, which is for the people who write the guide, has not. */
const PAGE_FILE = /^([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\.md$/

/** Whether the Kovo in `cliDir` has a `kovo guide`. @param {string} cliDir */
export const hasGuide = cliDir => existsSync(join(cliDir, 'guide', `${GUIDE}.md`))

/** The folder with the pages: of an install, else of the checkout this CLI runs from. @returns {string | null} */
const guideDir = () =>
  [join(INSTALL_DIR, 'guide'), join(INSTALL_DIR, '..', '..', 'docs', 'llms-install')].find(dir => existsSync(join(dir, `${GUIDE}.md`))) ?? null

/** What an answer says about the guide, to an agent that may be a new one. @param {string} kovo how to call Kovo */
export const guideFor = kovo => ({
  command: `${kovo} guide`,
  when: 'Only if you have not read it in this session. If you have, go on without opening it again.',
})

/**
 * `kovo status` is where an agent in a new session starts, so its answer names the guide; not while something runs, when an
 * agent that is at work asks again and again.
 * @template {unknown[]} Rest
 * @param {(status: string, message: string, data?: Record<string, any>, ...rest: Rest) => number} emit
 */
export const withGuide = emit => (/** @type {string} */ status, /** @type {string} */ message, data = {}, /** @type {Rest} */ ...rest) =>
  emit(status, message, data.next?.kind === 'running' ? data : { ...data, guide: guideFor('kovo') }, ...rest)

/**
 * @param {object} ctx CLI context @param {{ json?: boolean }} flags @param {string[]} positionals the page, or none for the guide
 * @returns {Promise<number>} the exit code
 */
export function cmdGuide(ctx, flags, [page]) {
  return onboardingCommand(ctx, flags, 'guide', async emit => {
    const dir = guideDir()
    if (dir === null) {
      throw new CliError('This Kovo was installed without its guide.', {
        hint: `Read it at ${docsAddress(`llms-install/${GUIDE}`)}; the pages it names are beside it.`,
      })
    }
    const pages = readdirSync(dir).flatMap(file => PAGE_FILE.exec(file)?.[1] ?? []).filter(name => name !== GUIDE).sort()
    if (page !== undefined && !pages.includes(page)) {
      throw new CliError(`The guide has no page "${page}". Its pages: ${pages.join(', ')}.`, {
        exitCode: 8,
        hint: 'Run `kovo guide <page>`, or `kovo guide` for the guide itself.',
      })
    }
    const file = join(dir, `${page ?? GUIDE}.md`)
    const text = readFileSync(file, 'utf8')
    if (flags.json) return emit('ok', text, { file, pages })
    // As it is in the file: the guide says itself how to call `kovo`.
    ctx.write(`(If your tool cuts this text short, read the rest in the file: ${file})\n\n${text}`)
    return 0
  })
}
