// The Kovo home's files on disk: where they are, how they are written, and what the CLI generates into them.
//
// Layout of the Kovo home (`~/.kovo`, `KOVO_HOME`, or `--dir`):
//   docker-compose.yml            bundled copy of the repo's compose file (CLI-managed)
//   docker/chromium-seccomp.json  bundled Chromium userns seccomp profile (CLI-managed)
//   compose.kovo-cli.yml          generated image pins for this CLI version (CLI-managed)
//   compose.kovo-local-lab.yml    local-lab consent overlay, written once by `kovo lab boot` (CLI-managed)
//   compose.kovo-lab-copies.yml   the lab copy gate, only in Kovo's own tests (`lab-copy-gate.mjs`; CLI-managed)
//   compose.override.yml          optional user customizations (never touched; auto-included)
//   .env                          optional user settings/secrets (never touched)
//   kovo-cli.json                 non-secret CLI state (tag, port, bind, compose project, managed file hashes)
//   pulled-images                 the images Kovo asked Docker to pull, one per line, for `kovo uninstall --purge`
//   pulled-image-ids.json         the server and scan worker images Kovo's pulls brought, by id, for the clean-up after an update
//   session.json                  owner-only (0600) session for `kovo scan` / `kovo runs`
import { createHash } from 'node:crypto'
import { appendFileSync, chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { replaceFile } from './private-file.mjs'
import { STATE_FILE, readState } from './util.mjs'
import { CLI_VERSION } from './version.mjs'

const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
export const BUNDLED_COMPOSE = join(ASSETS_DIR, 'docker-compose.yml')
export const BUNDLED_SECCOMP = join(ASSETS_DIR, 'chromium-seccomp.json')
export const BUNDLED_COPIES = join(ASSETS_DIR, 'docker-compose-copies.yml')

export const COMPOSE_FILE = 'docker-compose.yml'
export const SECCOMP_FILE = join('docker', 'chromium-seccomp.json')
export const PIN_FILE = 'compose.kovo-cli.yml'
export const USER_OVERRIDE_FILE = 'compose.override.yml'
export const LOCAL_LAB_FILE = 'compose.kovo-local-lab.yml'
export const DEFAULT_PORT = 8000
export const DEFAULT_BIND = '127.0.0.1'
export const DEFAULT_PROJECT = 'kovo'
export const SERVICES = Object.freeze(['kovo', 'docker-proxy'])
/** What `docker-compose-copies.yml` adds, by compose key: the gate; its network with the server, and the server's with the copies; the record of the labs, and the gate's journal. */
export const COPY_GATE_SERVICE = 'lab-copy-gate'
export const COPIES_NETWORKS = Object.freeze(['lab_copies_gate', 'lab_copies_reach'])
export const COPIES_VOLUMES = Object.freeze(['lab_copies_record', 'lab_copies_state'])
/** The volume with Kovo's database and the saved sign-ins (`kovo_data` of the compose file). @param {string} project */
export const dataVolumeName = project => `${project}_kovo_data`
/** The volume the scan workers share with the server. Its name on a stack called `kovo` has no project in front. @param {string} project */
export const scratchVolumeName = project => (project === DEFAULT_PROJECT ? 'kovo_scratch' : `${project}_kovo_scratch`)

const sha256 = buf => createHash('sha256').update(buf).digest('hex')

export function stackPaths(home) {
  return {
    home,
    compose: join(home, COMPOSE_FILE),
    seccomp: join(home, SECCOMP_FILE),
    pin: join(home, PIN_FILE),
    localLab: join(home, LOCAL_LAB_FILE),
    copies: join(home, 'compose.kovo-lab-copies.yml'),
    userOverride: join(home, USER_OVERRIDE_FILE),
    state: join(home, STATE_FILE),
    env: join(home, '.env'),
  }
}

/**
 * What Compose reads from the Kovo home for Kovo's own stack, and so all that Kovo's WSL distro gets for it. The Compose file is always
 * there, every other one only sometimes. @param {string} home
 * @returns {{ named: string[], found: string[] }} `named`: those it is told with `-f`, in this order; `found`: those it looks for itself
 */
export function composeFiles(home) {
  const paths = stackPaths(home)
  return {
    named: [paths.compose, paths.pin, paths.localLab, paths.copies, paths.userOverride],
    found: [paths.seccomp, paths.env],
  }
}

export function writeAtomic(file, content, mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, content, { mode })
  try {
    replaceFile(tmp, file)
    chmodSync(file, mode)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

export function writeState(home, patch) {
  const next = { ...readState(home), ...patch, cliVersion: CLI_VERSION, updatedAt: new Date().toISOString() }
  writeAtomic(stackPaths(home).state, `${JSON.stringify(next, null, 2)}\n`, 0o600)
  return next
}

const pulledImagesFile = home => join(home, 'pulled-images')

/** The images Kovo pulled (an older Kovo also recorded lab base images that Docker had already). @param {string} home @returns {string[]} */
export function pulledImages(home) {
  const file = pulledImagesFile(home)
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []
}

/** Remember a pull: only this list can later name an image that no container uses. @param {string} home @param {string} image */
export function recordPulledImage(home, image) {
  if (existsSync(home) && !pulledImages(home).includes(image)) appendFileSync(pulledImagesFile(home), `${image}\n`, { mode: 0o600 })
}

/** Minimal `.env` reader (KEY=VALUE, optional quotes, `#` comments) — read-only, never rewritten. */
export function readDotEnv(file) {
  const out = {}
  let raw
  try {
    raw = readFileSync(file, 'utf8')
  } catch {
    return out
  }
  for (const line of raw.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line)
    if (!m) continue
    let value = m[2]
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1)
    else value = value.replace(/\s+#.*$/, '')
    out[m[1]] = value
  }
  return out
}

/**
 * Materialize the bundled compose + seccomp files into `home`. CLI-managed files are kept in sync
 * with the bundled version (so a CLI upgrade upgrades the topology); a file the user edited by hand
 * is backed up to `<file>.bak-<timestamp>` before being replaced. `.env`, `compose.override.yml`,
 * session/state files, and Docker volumes are never touched.
 */
export function materializeStack(home, { now = Date.now } = {}) {
  const paths = stackPaths(home)
  mkdirSync(home, { recursive: true, mode: 0o700 })
  const state = readState(home)
  const managed = state.managedFiles ?? {}
  const result = { created: [], updated: [], unchanged: [], backups: [] }
  const nextManaged = {}
  for (const [rel, src, dest] of [[COMPOSE_FILE, BUNDLED_COMPOSE, paths.compose], [SECCOMP_FILE, BUNDLED_SECCOMP, paths.seccomp]]) {
    const bundled = readFileSync(src)
    const bundledHash = sha256(bundled)
    nextManaged[rel] = bundledHash
    if (!existsSync(dest)) {
      mkdirSync(dirname(dest), { recursive: true, mode: 0o755 })
      writeAtomic(dest, bundled)
      result.created.push(rel)
      continue
    }
    const currentHash = sha256(readFileSync(dest))
    if (currentHash === bundledHash) {
      result.unchanged.push(rel)
      continue
    }
    if (managed[rel] !== currentHash) {
      const backup = `${dest}.bak-${new Date(now()).toISOString().replace(/[:.]/g, '-')}`
      copyFileSync(dest, backup)
      result.backups.push(backup)
    }
    writeAtomic(dest, bundled)
    result.updated.push(rel)
  }
  writeState(home, { managedFiles: nextManaged })
  return result
}

/**
 * Generated compose overlay pinning the server image and the worker image the server spawns. `KOVO_STARTED_BY` tells the
 * server that this computer has the `kovo` command, so its signed-out page names `kovo login` instead of a Docker command.
 */
export function renderPinFile({ kovoImage, workerImage }) {
  return [
    '# Generated by @kovo-sh/cli — pins the Kovo images for this CLI version. Regenerated by `kovo up`;',
    '# put your own customizations in compose.override.yml instead (it is auto-included).',
    'services:',
    '  kovo:',
    `    image: ${JSON.stringify(kovoImage)}`,
    '    environment:',
    `      KOVO_WORKER_IMAGE: ${JSON.stringify(workerImage)}`,
    '      KOVO_STARTED_BY: "kovo-cli"',
    '',
  ].join('\n')
}

/**
 * Consent overlay for local-lab targets: sets the server's documented `KOVO_ALLOW_LOCAL_LAB=1` opt-in on the `kovo`
 * service only (docker-proxy and the server's LabRunner refusal are untouched). Written when the user chooses an app
 * that needs a lab; the user's own compose.override.yml is never edited.
 */
export function renderLocalLabFile() {
  return [
    '# Generated by @kovo-sh/cli when you chose an app that runs in a local lab (`kovo lab boot`).',
    '# It allows the Kovo server to test lab origins such as http://<lab>-web:3000. Delete it and run `kovo up` to revoke.',
    'services:',
    '  kovo:',
    '    environment:',
    '      KOVO_ALLOW_LOCAL_LAB: "1"',
    '',
  ].join('\n')
}

/** @returns {{ kind: 'enabled', file: string } | { kind: 'not_enabled' }} whether the consent overlay is in place */
export function localLabConsent(home) {
  const file = stackPaths(home).localLab
  return existsSync(file) && readFileSync(file, 'utf8') === renderLocalLabFile() ? { kind: 'enabled', file } : { kind: 'not_enabled' }
}
