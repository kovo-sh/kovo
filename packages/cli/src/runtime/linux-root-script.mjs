// The two scripts a person runs as root: the one that makes the changes Kovo's sandbox needs, and the one that undoes them.
// Kovo only writes them; it never runs sudo itself.
import { CHROMIUM_PROFILE_NAME } from './chromium-userns.mjs'
import { DELEGATE_FILE } from './linux-delegate.mjs'
import {
  APPARMOR_PROFILE_NAME, exists, identity, linuxPaths, readOrNull, RESUME_COMMAND, shQuote,
} from './linux-host.mjs'
import { recordKvmGroupAsk } from './linux-kvm.mjs'
import { moduleFile, profileFile, ROOT_MODULES, SYSCTL_FIXES, sysctlFile } from './linux-root-kernel.mjs'
import { addedPackages, keptPackages } from './linux-root-packages.mjs'
import { rootLine } from './linux-root-runner.mjs'
import { kvmGroupRoute } from './linux-session.mjs'

/**
 * @typedef {import('./linux-root-results.mjs').RootStep} RootStep
 * @typedef {import('./linux.mjs').RootFollowUp} RootFollowUp
 */

/** The root script's last line. It cannot know who runs setup: an agent, or a person in a terminal. */
const SCRIPT_DONE = 'Kovo: done. Go back to your coding agent. (No agent? Run kovo setup again.)'
/** The last line instead, when a program the script installed is there only from the next start of the computer on. */
const SCRIPT_RESTART = 'Kovo: one step is left. Restart the computer, then run setup again (tell your coding agent, or run kovo setup).'
/** The last line of the script that undoes it. */
const UNDO_DONE = 'Kovo: done. The system changes of Kovo setup are removed, and so is this script.'

/** What the script that undoes it says when it did not get to its end; it is still there then. */
const UNDO_FAILED = 'Kovo: not all system changes are removed yet. Run this script again.'

/**
 * The one EXIT trap of a root script, armed here and nowhere else: a second one, or `trap - EXIT`, takes it away. A step that has
 * something to say when the script fails sets `kovo_hint`, and one that has something to write down defines `kovo_record`. The
 * signals end the script through it too: dash runs no EXIT trap when one of them kills it.
 * @param {string} hint what to say when the script fails outside such a step
 * @param {string | null} endedFile where `kovo wait` reads the exit code; the user's own, so root never makes it. Null: nobody waits
 */
const oneEnd = (hint, endedFile) => [
  `kovo_hint=${shQuote(hint)}`,
  'kovo_record() { :; }',
  'kovo_ended() {',
  '  kovo_code=$?',
  "  trap '' HUP INT PIPE TERM",
  '  if [ "$kovo_code" -ne 0 ] && [ -n "$kovo_hint" ]; then echo "$kovo_hint" >&2 || :; fi',
  '  kovo_record || :',
  ...(endedFile === null ? [] : [`  if [ -f ${shQuote(endedFile)} ]; then echo "$kovo_code" >> ${shQuote(endedFile)}; fi`]),
  '}',
  'trap kovo_ended EXIT',
  "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 141' PIPE; trap 'exit 143' TERM",
]

/** "(1) a; (2) b" @param {string[]} items */
export const numbered = items => items.map((item, i) => `(${i + 1}) ${item}`).join('; ')

/**
 * Write a root script, never into a file that is there: a root shell may still read the last one (the agent's tool gave up, the
 * script went on), and it would go on in the middle of the new text. Deleting it leaves that shell its own copy.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} path @param {string} text
 */
async function writeScript(ctx, path, text) {
  if (await exists(ctx, path)) await ctx.fs.rm(path, { recursive: true, force: true })
  await ctx.fs.writeFile(path, text, { mode: 0o700 })
}

/**
 * Write the one root-fix script. `about` and `script.changes` come from the same steps as the script, so they always say
 * what it does. The same script still on disk means it was offered before and the need is still there
 * ({@link dropOfferedScript} removes it once the sandbox works).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
export async function writeRootScript(ctx, reasons, steps) {
  const p = linuxPaths(ctx.homedir)
  const text = ['#!/bin/sh', '# One-time root setup so Kovo can run its sandbox without sudo.', 'set -eu',
    ...oneEnd('', p.enableEnded),
    ...steps.flatMap(step => [`# ${step.change}`, ...step.lines]),
    `if [ -n "\${kovo_restart:-}" ]; then echo ${shQuote(SCRIPT_RESTART)}`, `else echo ${shQuote(SCRIPT_DONE)}; fi`, ''].join('\n')
  const again = (await readOrNull(ctx, p.enableScript)) === text ? ' If the script printed an error, show it to your agent.' : ''
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await writeScript(ctx, p.enableScript, text)
  await ctx.fs.writeFile(p.enableEnded, '')
  // Made here, so it stays the user's file when the root script appends to it.
  if (steps.some(step => step.ledger !== undefined) && !(await exists(ctx, p.rootLedger))) await ctx.fs.writeFile(p.rootLedger, '')
  ctx.log(`linux runtime: wrote ${p.enableScript} (${reasons.join('; ')})`)
  const line = await rootLine(ctx, `sh ${shQuote(p.enableScript)}`)
  return {
    line,
    about: `${reasons.join('; ')}. The script makes only the changes Kovo's sandbox needs: ${numbered(steps.map(s => s.change))}. ` +
      `To undo them later: ${numbered(steps.map(s => s.undo))}.${again}`,
    script: { changes: steps.map(({ change, undo }) => ({ change, undo })), adminLine: line.adminLine },
  }
}

/**
 * Write the root-fix script and hand it to the human ({@link rootRunner}).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
export async function needsHuman(ctx, reasons, steps) {
  const user = (await identity(ctx)).user
  const { line, about, script } = await writeRootScript(ctx, reasons, steps)
  const kvm = await kvmGroupRoute(ctx, user)
  await recordKvmGroupAsk(ctx, user)
  return {
    kind: 'needs_human',
    reason: `The sandbox needs a one-time system change: ${about}`,
    script,
    action: `Run \`${line.command}\` (${line.how}) to allow Kovo's sandbox, then run \`${RESUME_COMMAND}\`.${line.note}`,
    resumeCommand: RESUME_COMMAND,
    // Its command works only after an admin step and a new login, so it never leads.
    later: kvm.kind === 'kvm_group'
      ? [{ title: `Instead of the script, only after an admin step and a new login: ${kvm.title}`, command: kvm.command }]
      : [],
  }
}

/** The sandbox works: the root script did its job, so a later need is a new one. @param {import('./linux.mjs').RuntimeCtx} ctx */
export async function dropOfferedScript(ctx) {
  const { enableScript, enableEnded } = linuxPaths(ctx.homedir)
  for (const file of [enableScript, enableEnded]) if (await exists(ctx, file)) await ctx.fs.rm(file, { recursive: true, force: true })
}

/**
 * Root-owned leftovers from Kovo's enable-sandbox.sh, as one script outside `~/.kovo`. Packages are only named, and left
 * commented out in the script: other software may depend on them, so alone they need no script and no admin.
 * The script deletes itself at its end; `set -e` ends it before that when a change could not be removed.
 * @returns {Promise<RootFollowUp>}
 */
export async function writeRootUninstall(ctx) {
  const p = linuxPaths(ctx.homedir)
  const leftovers = []
  const lines = []
  for (const name of [APPARMOR_PROFILE_NAME, CHROMIUM_PROFILE_NAME]) {
    const file = profileFile(name)
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`apparmor_parser -R ${file} || true`, `rm -f ${file}`)
  }
  for (const [, key] of SYSCTL_FIXES) {
    const file = sysctlFile(key)
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`rm -f ${file}`)
  }
  for (const file of ROOT_MODULES.map(moduleFile)) {
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`rm -f ${file}`)
  }
  if (await exists(ctx, DELEGATE_FILE)) {
    leftovers.push(DELEGATE_FILE)
    lines.push(`rm -f ${DELEGATE_FILE}`, 'systemctl daemon-reload || true')
  }
  const packages = await keptPackages(ctx)
  for (const { manager, pkg } of await addedPackages(ctx)) {
    lines.push(`# ${manager.remove(pkg)}  # uncomment if nothing else needs it`)
  }
  if (leftovers.length === 0) {
    await ctx.fs.rm(p.uninstallRootScript, { recursive: true, force: true })
    return { kind: 'none', packages }
  }
  const script = ['#!/bin/sh', '# Remove the system changes Kovo\'s one-time root setup made.', 'set -eu',
    ...oneEnd(UNDO_FAILED, null), ...lines,
    `rm -f ${shQuote(p.uninstallRootScript)}`, `echo ${shQuote(UNDO_DONE)}`, ''].join('\n')
  await writeScript(ctx, p.uninstallRootScript, script)
  const line = await rootLine(ctx, `sh ${shQuote(p.uninstallRootScript)}`)
  return { kind: 'needs_root', script: p.uninstallRootScript, ...line, leftovers, packages }
}
