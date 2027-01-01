// Everything a lab boot writes into the repo's `.kovo/` before the engine reads it: the lab's own sign-in clients and
// Supabase keys (`.kovo/.env`), `.kovo/.gitignore`, and vendor decisions with the keys of their fakes. `labBoot` runs this
// first and only then asks for the copy the engine reads (`input.labSource`), whose answer is the only path of the repo the
// boot hands the engine. A new writer belongs in here: there is no engine path yet, so it cannot run after the copy.
// (The one later write is the build hosts a build just learned, `lab-build-hosts.mjs`: only Kovo reads them, on the host.)
//
// The keys written are only as good as the copy: when a boot or restore ends between the two, `<home>/labs/<project>.copy-due`
// stays behind and the next restore makes the copy, although it finds every key in place.
import { existsSync, lstatSync, readdirSync, rmSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { redactText } from './fix-prompt.mjs'
import { labClerkSecrets, labClerkWiring, prepareLabClerk, TYPE_CLERK_KEYS } from './lab-clerk.mjs'
import { LAB_COMPOSE_FILE, labHosts, labProjectName } from './lab-engine.mjs'
import { labFilePlace, rememberLabFolder } from './lab-folders.mjs'
import { mintSignInClients, readLabSignIn } from './lab-idp.mjs'
import { labEnvProblem, labSecretsToHide, prepareLabRepo, readAddressForm } from './lab-repo-config.mjs'
import { makeServiceKeys, readSignInServices } from './lab-sign-in-services.mjs'
import { mintLabSupabase, SUPABASE_NAME } from './lab-supabase.mjs'
import { readLabSupabase } from './lab-supabase-config.mjs'
import { settleLabVendors } from './lab-vendors.mjs'

/**
 * @typedef {{ kind: 'written', repoDir: string, composePath: string, shown: string, project: string,
 *   naming: import('./lab-engine.mjs').LabNaming,
 *   git: import('./lab-repo-copy.mjs').GitRunner,
 *   signInFile: Exclude<ReturnType<typeof readLabSignIn>, { kind: 'invalid' }>,
 *   supabase: Exclude<ReturnType<typeof readLabSupabase>, { kind: 'invalid' }>,
 *   signInServices: import('./lab-sign-in-services.mjs').ServiceOn[],
 *   prepared: Extract<import('./lab-repo-config.mjs').LabRepoPreflight, { kind: 'prepared' }>,
 *   vendors: import('./lab-vendors.mjs').VendorReport[],
 *   clerk: Exclude<Awaited<ReturnType<typeof prepareLabClerk>>, { kind: 'failed' | 'old_library' }>,
 *   clerked: ReturnType<typeof labClerkWiring> }} WrittenLabFiles `repoDir`, `composePath`: host paths; `shown`: the lab
 *   file, repo-relative POSIX
 * @typedef {WrittenLabFiles | { kind: 'refused', fixBy: 'compose_file' | 'this_computer' | 'kovo', hint: string,
 *   fixes: import('./lab-network.mjs').KovoFix[] }
 *   | Extract<import('./lab-boot.mjs').LabBootResult, { kind: 'lab_file_missing' | 'vendor_choice' }>} LabFiles
 */

/** @param {string} home @param {string} project */
const copyDueFile = (home, project) => join(home, 'labs', `${project}.copy-due`)

/**
 * Say, before the first write to `.kovo/`, that the engine's copy is about to be older, and remember the folder for the uninstall.
 * @param {string} home @param {string} project @param {string} repo
 */
function beforeLabWrites(home, project, repo) {
  rememberLabFolder(home, project, repo)
  markCopyDue(home, project)
}

/** The next restore makes the engine's copy. @param {string} home @param {string} project */
export const markCopyDue = (home, project) => writeFileDurable(copyDueFile(home, project), '', 0o600)

/** The engine reads what `.kovo/` holds now. @param {string} home @param {string} project */
export const clearCopyDue = (home, project) => rmSync(copyDueFile(home, project), { force: true })

/** Every file under the repo's `.kovo/` with what changes when it is written or replaced; none without that folder. @param {string} repo */
function labFileStamps(repo) {
  const root = join(repo, '.kovo')
  if (!existsSync(root) || !statSync(root).isDirectory()) return ''
  const names = readdirSync(root, { recursive: true, encoding: 'utf8' }).sort()
  return JSON.stringify(names.map(name => {
    const st = lstatSync(join(root, name), { bigint: true, throwIfNoEntry: false })
    return st === undefined || st.isDirectory() ? [name] : [name, ...[st.ino, st.size, st.mtimeNs, st.ctimeNs].map(String)]
  }))
}

/**
 * Call before a restore writes to `.kovo/`; call the answer after its last write to learn whether the engine's copy is now
 * older than the repo (by this restore, or by an earlier boot or restore that never got to its copy).
 * @param {string} home @param {string} project @param {string} repo @returns {() => boolean}
 */
export function trackLabWrites(home, project, repo) {
  const wasDue = existsSync(copyDueFile(home, project))
  const before = labFileStamps(repo)
  beforeLabWrites(home, project, repo)
  return () => {
    const due = wasDue || labFileStamps(repo) !== before
    if (!due) clearCopyDue(home, project)
    return due
  }
}

/**
 * @param {'compose_file' | 'this_computer' | 'kovo'} fixBy @param {string} hint @param {import('./lab-network.mjs').KovoFix[]} fixes
 * @returns {Extract<LabFiles, { kind: 'refused' }>}
 */
const refused = (fixBy, hint, fixes = []) => ({ kind: 'refused', fixBy, hint, fixes })

/**
 * Check the lab file is there, then write and read back the repo's lab config. The engine is not touched.
 * @param {import('./lab-boot.mjs').LabCtx} ctx @param {import('./lab-boot.mjs').LabBootInput} input
 * @param {import('./lab-boot.mjs').LabBootSecrets} secrets filled with the `.kovo/.env` values once read (`lab`) and the
 *   Clerk keys compose gets as process env, after those the lab may run on now
 * @returns {Promise<LabFiles>}
 */
export async function writeLabFiles(ctx, input, secrets) {
  const repoDir = resolve(ctx.cwd, input.repo)
  const composePath = resolve(repoDir, input.composeFile)
  const shown = labFilePlace(repoDir, input.composeFile)
  if (shown === null) {
    const right = join(repoDir, LAB_COMPOSE_FILE)
    return refused('compose_file', `${composePath} is outside ${join(repoDir, '.kovo')}. Write the lab compose file to ${right}.`)
  }
  if (!existsSync(composePath)) return { kind: 'lab_file_missing', path: composePath, said: '' }
  if (!statSync(composePath).isFile())
    return refused('compose_file', `${composePath} is not a file. Write the lab compose file there, then retry.`)
  const git = args => ctx.runner('git', args, {})
  const envProblem = labEnvProblem(repoDir)
  if (envProblem !== null) return refused('compose_file', envProblem)
  // Before the lab file and `.kovo/.env` are read: the app's sign-in client id and secret must be in there.
  const signInFile = readLabSignIn(repoDir)
  if (signInFile.kind === 'invalid') return refused('compose_file', signInFile.reason)
  const standing = readSignInServices(repoDir)
  if (standing.kind === 'invalid') return refused('compose_file', standing.reason)
  const signInServices = standing.services
  const address = readAddressForm(repoDir)
  if (address.kind === 'invalid') return refused('compose_file', address.reason)
  const project = labProjectName(repoDir)
  const naming = { project, form: address.form }
  beforeLabWrites(input.home, project, repoDir)
  mintSignInClients(repoDir, signInFile)
  makeServiceKeys(repoDir, signInServices)
  const supabase = readLabSupabase(repoDir, signInFile, labHosts(naming, SUPABASE_NAME))
  if (supabase.kind === 'invalid') return refused('compose_file', supabase.reason)
  mintLabSupabase(repoDir, supabase, ctx.now())
  const prepared = await prepareLabRepo(repoDir, git)
  if (prepared.kind === 'refused') return refused(prepared.fixBy, redactText(prepared.hint))
  secrets.lab.push(...labSecretsToHide(repoDir))
  // What runs of the lab goes on with its own keys until this boot gets to its containers.
  secrets.clerk.push(...labClerkSecrets(input.home, project, repoDir))
  const settled = await settleLabVendors(repoDir, git)
  if (settled.kind === 'invalid') return refused('compose_file', settled.reason)
  if (settled.kind === 'ask') return { kind: 'vendor_choice', reason: settled.reason, questions: settled.questions }
  const { vendors } = settled
  // Again, now with the secrets just made for the vendors.
  secrets.lab.splice(0, secrets.lab.length, ...labSecretsToHide(repoDir))
  const clerk = await prepareLabClerk({ fetch: input.fetch, now: ctx.now, git }, { home: input.home, project, repo: repoDir, vendors })
  if (clerk.kind === 'failed') return refused('kovo', clerk.reason)
  if (clerk.kind === 'old_library') {
    return refused('this_computer', clerk.reason,
      [{ text: 'The user runs this in their own terminal and types both of their own Clerk development keys', command: TYPE_CLERK_KEYS }])
  }
  const clerked = labClerkWiring(clerk, vendors, prepared.externalServices)
  secrets.clerk.push(...clerked.secrets)
  return {
    kind: 'written', repoDir, composePath, shown, project, naming, git, signInFile, supabase, signInServices, prepared, vendors, clerk,
    clerked,
  }
}
