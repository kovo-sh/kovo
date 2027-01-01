// Labs on the Linux Kovo VM. Host file sharing stays off, so the repo is mirrored into the guest through the Docker
// API (a tar through `docker cp`, merged into the guest's copy: `lab-copy.mjs`) at the SAME absolute path: compose (run on the
// host) resolves build contexts on the host and bind mounts in the guest, and both see the same files. Ports a lab publishes in the guest are forwarded
// from host 127.0.0.1, so `http://127.0.0.1:<port>` opens the app on this computer as with a native engine. The lab
// policy binds published ports to 127.0.0.1, which in the guest is the VM's own loopback that QEMU's forward (to the
// guest NIC) cannot reach; a relay container on the guest's host network listens on the guest NIC address at the
// same port and pipes to the guest loopback. The guest NIC is reachable only through QEMU's forwards, which bind host
// 127.0.0.1 only, so the relay exposes the port to nothing beyond this computer's loopback.
import { basename, dirname, join } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName, RELAY_LABEL } from './lab-boot.mjs'
import { MERGE_NEXT, mergeContainer, mergeProgram, refreshLabCopy } from './lab-copy.mjs'
import { listRepoFiles, repoTar } from './lab-repo-copy.mjs'
import { resolveHome } from './rpc.mjs'
import { runtimeFor } from './runtime/index.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'
import { resolveStackConfig } from './stack.mjs'

/**
 * @typedef {{ kind: 'forwarded', port: number, url: string } | { kind: 'not_forwarded', port: number, reason: string }
 *   | { kind: 'published', port: number, url: string }}
 *   HostPort one TCP port a lab service publishes: `forwarded` / `not_forwarded` inside the Kovo VM (forwarded from host
 *   127.0.0.1), `published` by a native engine straight onto this computer (rootless Docker, Colima)
 * @typedef {{ kind: 'ports', ports: HostPort[] } | { kind: 'not_applicable', reason: string }
 *   | { kind: 'failed', reason: string }} PublishResult `not_applicable`: Kovo does not map the engine's port binds to
 *   this computer (Windows, where the engine runs in a WSL2 VM)
 * @typedef {(args: string[], options?: { input?: Buffer }) => Promise<{ code: number, stdout: string, stderr: string }>}
 *   Docker
 */

/** Guest bind addresses QEMU's forward (to the guest's slirp NIC) can reach. */
const REACHABLE_BINDS = new Set(['', '0.0.0.0', '::'])
/** The guest loopback bind the lab policy requires; relayed to the guest NIC. */
const GUEST_LOOPBACK = '127.0.0.1'
/**
 * The guest's address on QEMU's user network: `linux-vm-qemu.mjs` starts `-netdev user` without `net=` / `dhcpstart=`, so
 * QEMU's DHCP hands the guest its documented default, the address `hostfwd` targets when no guest address is given.
 */
const GUEST_NIC = '10.0.2.15'
/** Relay (node -e, args: listen address, port): pipe each connection on the guest NIC to the guest loopback. */
const RELAY_SCRIPT = [
  "const net = process.getBuiltinModule('node:net')",
  'const [, host, port] = process.argv',
  'net.createServer(c => {',
  `  const u = net.connect(Number(port), '${GUEST_LOOPBACK}')`,
  "  c.on('error', () => u.destroy()); u.on('error', () => c.destroy())",
  '  c.pipe(u).pipe(c)',
  '}).listen(Number(port), host)',
].join('\n')

/** True when Kovo drives the Linux Kovo VM (setup selected it). */
export const onKovoVm = ctx => ctx.platform === 'linux' && selectedLinuxEngine(resolveHome(ctx)) === 'vm'

/**
 * Bring the guest's copy of `repo` up to date with a snapshot (git-tracked plus untracked-but-not-ignored files) owned by
 * this user, through a helper container of the Kovo server image (already in the guest). What the lab wrote into the copy stays.
 * @param {{ runner: Function }} ctx @param {Docker} docker
 * @param {{ repo: string, image: string, uid: number, gid: number, mode: import('./lab-copy.mjs').CopyMode }} input
 * @returns {Promise<{ kind: 'mirrored', files: number } | { kind: 'failed', reason: string }>}
 */
export async function mirrorRepo(ctx, docker, { repo, image, uid, gid, mode }) {
  const parent = dirname(repo)
  if (parent === repo || parent === '/') return { kind: 'failed', reason: `Kovo cannot mirror ${repo} into its VM.` }
  const listed = await listRepoFiles(repo, args => ctx.runner('git', args, {}))
  if (listed.kind === 'failed') return { kind: 'failed', reason: redactText(listed.reason) }
  const state = join(parent, `.${basename(repo)}.kovo-copy`)
  const created = await docker(['create', ...mergeContainer({ copy: repo, state, mounts: [], image, mode })])
  const id = created.stdout.trim()
  if (created.code !== 0 || !/^[0-9a-f]{12,64}$/.test(id)) return failed('Preparing the copy into the Kovo VM', created)
  try {
    const tar = repoTar(repo, listed.files, { prefix: MERGE_NEXT.slice(1), uid, gid })
    // Without `-a`: with it Docker gives every file to the container's user (root) instead of the owner in the archive.
    const copied = await docker(['cp', '-', `${id}:/`], { input: tar })
    if (copied.code !== 0) return failed('Copying the app into the Kovo VM', copied)
    const merged = await docker(['start', '-a', '-i', id], { input: Buffer.from(mergeProgram()) })
    if (merged.code !== 0) return failed('Updating the copy of the app in the Kovo VM', merged)
    return { kind: 'mirrored', files: listed.files.length }
  } finally {
    await docker(['rm', '-f', id])
  }
}

/**
 * TCP ports the lab project's containers publish inside the guest (`docker inspect` port bindings), each forwarded
 * from host 127.0.0.1 through `forward`. A port bound to the guest's own 127.0.0.1 first gets a relay on the guest NIC
 * (a container of `relayImage`, which ships `node`); a port bound to any other guest address is reported, not forwarded.
 * @param {Docker} docker @param {string} project lab compose project
 * @param {(f: { hostPort: number, guestPort: number }) => Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>} forward
 * @param {string} relayImage image (already in the guest) the loopback relays run from
 * @returns {Promise<PublishResult>}
 */
export async function publishPorts(docker, project, forward, relayImage) {
  const cleared = await clearRelays(docker, project)
  if (cleared !== null) return cleared
  const ports = await boundPorts(docker, project)
  if (ports.kind === 'failed') return ports
  /** @type {HostPort[]} */
  const out = []
  for (const [port, binds] of ports.ports) {
    const reachable = [...binds].some(bind => REACHABLE_BINDS.has(bind))
    if (!reachable && !binds.has(GUEST_LOOPBACK)) {
      const where = [...binds].join(', ')
      out.push({ kind: 'not_forwarded', port, reason: `the lab binds it to ${where} in the Kovo VM; bind it to "${GUEST_LOOPBACK}"` })
      continue
    }
    if (!reachable) {
      const relay = await startRelay(docker, project, port, relayImage)
      if (relay !== null) {
        out.push({ kind: 'not_forwarded', port, reason: relay })
        continue
      }
    }
    const result = await forward({ hostPort: port, guestPort: port })
    out.push(
      result.kind === 'ok'
        ? { kind: 'forwarded', port, url: `http://127.0.0.1:${port}` }
        : { kind: 'not_forwarded', port, reason: result.reason },
    )
  }
  return { kind: 'ports', ports: out }
}

/**
 * TCP ports the lab project's containers publish on their engine host (`docker inspect` port bindings), sorted, each
 * with the host addresses it is bound to.
 * @param {Docker} docker @param {string} project lab compose project
 * @returns {Promise<{ kind: 'bound', ports: [number, Set<string>][] } | { kind: 'failed', reason: string }>}
 */
async function boundPorts(docker, project) {
  const ps = await docker(['ps', '-q', '--filter', `label=com.docker.compose.project=${project}`])
  if (ps.code !== 0) return failed('Listing the lab containers', ps)
  const ids = ps.stdout.split('\n').map(line => line.trim()).filter(Boolean)
  if (ids.length === 0) return { kind: 'bound', ports: [] }
  const inspected = await docker(['inspect', ...ids])
  if (inspected.code !== 0) return failed('Inspecting the lab containers', inspected)
  /** @type {Map<number, Set<string>>} port -> the host addresses it is bound to */
  const ports = new Map()
  for (const container of JSON.parse(inspected.stdout)) {
    for (const [spec, bindings] of Object.entries(container?.NetworkSettings?.Ports ?? {})) {
      if (!spec.endsWith('/tcp') || !Array.isArray(bindings)) continue
      for (const binding of bindings) {
        const port = Number(binding?.HostPort)
        if (!Number.isInteger(port) || port < 1) continue
        ports.set(port, (ports.get(port) ?? new Set()).add(String(binding?.HostIp ?? '')))
      }
    }
  }
  return { kind: 'bound', ports: [...ports].sort((a, b) => a[0] - b[0]) }
}

/**
 * The ports a native engine (system or rootless Docker on Linux, Colima on macOS) publishes for the lab: the engine
 * binds them on this computer, so each loopback or wildcard bind opens at `http://127.0.0.1:<port>` (Colima forwards
 * its guest's loopback and wildcard binds to host 127.0.0.1). A bind to another address is reported at that address.
 * @param {Docker} docker @param {string} project lab compose project @returns {Promise<PublishResult>}
 */
export async function nativePublishedPorts(docker, project) {
  const ports = await boundPorts(docker, project)
  if (ports.kind === 'failed') return ports
  return {
    kind: 'ports',
    ports: ports.ports.map(([port, binds]) => {
      const reachable = [...binds].some(bind => REACHABLE_BINDS.has(bind) || bind === GUEST_LOOPBACK)
      const other = [...binds][0] ?? ''
      const host = reachable ? GUEST_LOOPBACK : other.includes(':') ? `[${other}]` : other
      return { kind: /** @type {const} */ ('published'), port, url: `http://${host}:${port}` }
    }),
  }
}

/** Remove the relays an earlier publish of `project` started. @returns {Promise<PublishResult | null>} null when cleared */
async function clearRelays(docker, project) {
  const listed = await docker(['ps', '-aq', '--filter', `label=${RELAY_LABEL}=${project}`])
  if (listed.code !== 0) return failed('Listing the lab port relays', listed)
  const ids = listed.stdout.split('\n').map(line => line.trim()).filter(Boolean)
  if (ids.length === 0) return null
  const removed = await docker(['rm', '-f', ...ids])
  return removed.code === 0 ? null : failed('Removing the old lab port relays', removed)
}

/**
 * Start a relay from the guest NIC to the guest loopback for `port`, on the guest's host network with no capability
 * beyond binding the port. @returns {Promise<string | null>} null when started, else why not
 */
async function startRelay(docker, project, port, image) {
  const started = await docker([
    'run', '-d', '--rm', '--init', '--name', `${project}-kovo-relay-${port}`, '--label', `${RELAY_LABEL}=${project}`,
    '--network', 'host', '--user', '0:0', '--read-only', '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE',
    '--security-opt', 'no-new-privileges', '--entrypoint', 'node', image, '-e', RELAY_SCRIPT, GUEST_NIC, String(port),
  ])
  return started.code === 0 ? null : failed(`Relaying port ${port} from the Kovo VM's 127.0.0.1`, started).reason
}

/**
 * Production ports for setup / lab boot (tests override them).
 */
export const labVmDeps = {
  /**
   * Once per lab boot on the Kovo VM (in its job, never per poll).
   * @returns {Promise<{ kind: 'mirrored', files: number } | { kind: 'failed', reason: string }>}
   */
  mirrorLabRepo: async (ctx, repo) => {
    const home = resolveHome(ctx)
    const engine = labEngine(ctx, home)
    const image = resolveStackConfig(ctx, home).kovoImage
    const owner = { uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 }
    return refreshLabCopy(home, labProjectName(repo), mode => mirrorRepo(ctx, engine.docker, { repo, image, ...owner, mode }))
  },
  /**
   * Forward the lab's published ports when Kovo runs on its VM; report the ones a native engine publishes on this
   * computer as they are. On Windows the engine runs in a WSL2 VM whose port binds Kovo does not map to this
   * computer's loopback, so it reports `not_applicable` rather than a port list. @returns {Promise<PublishResult>}
   */
  publishLabPorts: async (ctx, home, repo) => {
    if (ctx.platform === 'win32')
      return { kind: 'not_applicable', reason: 'On Windows the lab runs in a WSL2 VM: Kovo reaches it on the lab network.' }
    if (!onKovoVm(ctx)) return nativePublishedPorts(labEngine(ctx, home).docker, labProjectName(repo))
    const runtime = await runtimeFor(ctx, false).ensureRunning()
    if (runtime.kind !== 'ready' || !('publish' in runtime)) return { kind: 'failed', reason: 'The Kovo VM is not running.' }
    const relayImage = resolveStackConfig(ctx, home).kovoImage
    return publishPorts(labEngine(ctx, home).docker, labProjectName(repo), runtime.publish, relayImage)
  },
}

function failed(what, res) {
  return { kind: 'failed', reason: redactText(`${what} failed: ${lastLine(res)}`) }
}

function lastLine(res) {
  return String(res.stderr || res.stdout || `exit ${res.code}`).trim().split('\n').at(-1) ?? ''
}
