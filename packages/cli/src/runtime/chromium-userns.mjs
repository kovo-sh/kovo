// Chromium's sandbox inside the kovo container needs unprivileged user namespaces. Ubuntu 23.10+/24.04 kernels deny
// them (`kernel.apparmor_restrict_unprivileged_userns=1`) unless an AppArmor profile grants `userns`. Kovo's fix is one
// profile scoped to the Playwright headless shell in the kovo image: the restriction stays on for everything else,
// the sysctl is never turned off and Chromium never runs with `--no-sandbox`.
// One definition serves every kernel Kovo installs it on: the native Linux host (`linux.mjs` writes it into the
// root script the user runs) and Kovo's own VMs (macOS Colima profile, Linux Kovo VM), where Kovo runs
// {@link usernsRepairCommand} as root itself.

export const CHROMIUM_PROFILE_NAME = 'kovo-chromium-userns'
export const CHROMIUM_PROFILE_PATH = `/etc/apparmor.d/${CHROMIUM_PROFILE_NAME}`
export const APPARMOR_RESTRICT_SYSCTL = '/proc/sys/kernel/apparmor_restrict_unprivileged_userns'

/** How to allow the sandbox on a Linux host, for `kovo doctor`; the server's reports repeat it (`src/shared/browser-starts.ts`). */
export const CHROMIUM_USERNS_HINT = 'Run `kovo setup --json`: it writes ~/.kovo/run/enable-sandbox.sh with the scoped '
  + `${CHROMIUM_PROFILE_PATH} AppArmor profile (the restriction stays on for everything else); run that script once as root.`

/** docs/DOCKER.md fix 1 verbatim: userns only for the Playwright headless shell inside the kovo image. */
export function chromiumProfile() {
  return [
    'abi <abi/4.0>,',
    'include <tunables/global>',
    '',
    `profile ${CHROMIUM_PROFILE_NAME} /opt/ms-playwright/chromium_headless_shell-*/** flags=(unconfined) {`,
    '  userns,',
    `  include if exists <local/${CHROMIUM_PROFILE_NAME}>`,
    '}',
  ].join('\n')
}

/** Root shell lines that write `profile` to /etc/apparmor.d/<name> and load it. @param {string} name @param {string} profile */
export function profileLines(name, profile) {
  return [`cat > /etc/apparmor.d/${name} <<'KOVO_EOF'`, profile, 'KOVO_EOF', `apparmor_parser -r /etc/apparmor.d/${name}`]
}

/** The exact root commands that allow Chromium's sandbox on a kernel with the restriction on. */
export const chromiumProfileLines = () => profileLines(CHROMIUM_PROFILE_NAME, chromiumProfile())

/**
 * @typedef {'unrestricted' | 'present' | 'loaded' | 'written'} UsernsRepairState
 *   `unrestricted`: the kernel does not restrict userns (nothing to do); `present`: the profile was already current and
 *   loaded; `loaded`: it was current but not loaded (now loaded); `written`: it was absent or different (now written and
 *   loaded)
 * @typedef {{ kind: 'repaired', state: UsernsRepairState } | { kind: 'failed', reason: string }} UsernsRepair
 */

const REPORT = `${CHROMIUM_PROFILE_NAME}:`
const STATES = /** @type {const} */ (['unrestricted', 'present', 'loaded', 'written'])

/**
 * Idempotent root script for a Kovo-owned VM: when the restriction is on, write the profile if it is absent or differs
 * and load it if it is not loaded; enable the AppArmor unit so /etc/apparmor.d loads at every boot. Prints exactly one
 * `kovo-chromium-userns: <state>` line.
 */
export function usernsRepairScript() {
  return [
    'set -eu',
    `file=${CHROMIUM_PROFILE_PATH}`,
    `if [ "$(cat ${APPARMOR_RESTRICT_SYSCTL} 2>/dev/null || echo 0)" != 1 ]; then echo '${REPORT} unrestricted'; exit 0; fi`,
    "want=$(cat <<'KOVO_EOF'",
    chromiumProfile(),
    'KOVO_EOF',
    ')',
    'state=present',
    'if [ "$(cat "$file" 2>/dev/null || true)" != "$want" ]; then',
    '  printf \'%s\\n\' "$want" > "$file.kovo-tmp"',
    '  mv "$file.kovo-tmp" "$file"',
    '  state=written',
    'fi',
    `if [ "$state" = written ] || ! grep -q '^${CHROMIUM_PROFILE_NAME} ' /sys/kernel/security/apparmor/profiles; then`,
    '  apparmor_parser -r "$file"',
    '  [ "$state" = written ] || state=loaded',
    'fi',
    'if command -v systemctl >/dev/null 2>&1 && systemctl cat apparmor.service >/dev/null 2>&1 \\',
    '  && ! systemctl is-enabled --quiet apparmor.service; then systemctl enable --quiet apparmor.service; fi',
    `echo "${REPORT} $state"`,
  ].join('\n')
}

/**
 * {@link usernsRepairScript} as one shell command line for a root shell: base64 (only `[A-Za-z0-9+/=]`), so no
 * ssh / limactl quoting layer can change it.
 */
export function usernsRepairCommand() {
  return `echo ${Buffer.from(usernsRepairScript()).toString('base64')} | base64 -d | sh`
}

/**
 * Read the result of {@link usernsRepairCommand}: repaired only on exit 0 with its report line.
 * @param {{ code: number, stdout?: string, stderr?: string }} res @returns {UsernsRepair}
 */
export function readUsernsRepair(res) {
  const lines = String(res.stdout ?? '').split(/\r?\n/).map(line => line.trim())
  const state = STATES.find(s => lines.includes(`${REPORT} ${s}`))
  if (res.code === 0 && state !== undefined) return { kind: 'repaired', state }
  const output = `${res.stderr ?? ''}\n${res.stdout ?? ''}`.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
  return { kind: 'failed', reason: `exit ${res.code}${output.length > 0 ? `: ${output.join(' | ')}` : ''}` }
}
