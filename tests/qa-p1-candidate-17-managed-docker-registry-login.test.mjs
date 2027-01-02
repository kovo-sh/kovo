/**
 * P1 candidate 17 (proof only): Kovo's own Docker client (`DOCKER_CONFIG=<Kovo's private dir>`) must still reach the
 * registry logins the user made with `docker login` in `~/.docker`, because `stageBaseImages` pulls every Dockerfile
 * base image through that client before the sealed build.
 * Drives the real Linux Kovo-VM client argv (`kovoClientsReady`) into the real `stageBaseImages`, with a POSIX `docker`
 * shim at Kovo's pinned CLI path that resolves its config dir exactly like the docker CLI does (`$DOCKER_CONFIG`, else
 * `$HOME/.docker`) and refuses a private pull without an `auths` entry for the registry.
 * Hermetic: temp home only; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, 'src', file)).href)
const linux = await load('runtime/linux.mjs')
const { stageBaseImages } = await load('lab-base-images.mjs')

const PRIVATE_REF = 'ghcr.io/app-a/private-base:1'

/** A docker CLI stand-in: config dir like the real CLI; `pull` needs the registry in that dir's config.json `auths`. */
const SHIM = `#!/bin/sh
cfg="\${DOCKER_CONFIG:-$HOME/.docker}"
case "$1" in
  pull)
    if [ -f "$cfg/config.json" ] && grep -q '"ghcr.io"' "$cfg/config.json"; then echo "pulled $2"; exit 0; fi
    echo "Error response from daemon: Head \\"https://ghcr.io/v2/app-a/private-base/manifests/1\\": unauthorized" >&2
    exit 1 ;;
  *) echo "save not stubbed" >&2; exit 1 ;;
esac
`

test("Kovo's managed docker client pulls a private base image the user signed in to with `docker login`", async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-p1-17-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  // The user ran `docker login ghcr.io`: the login lives in ~/.docker/config.json.
  mkdirSync(join(home, '.docker'), { recursive: true })
  writeFileSync(
    join(home, '.docker', 'config.json'),
    JSON.stringify({ auths: { 'ghcr.io': { auth: 'dXNlcjp0b2tlbg==' } } }),
  )
  // Kovo's pinned CLI installed at its real path.
  const p = linux.linuxPaths(home)
  mkdirSync(dirname(p.docker), { recursive: true })
  writeFileSync(p.docker, SHIM)
  chmodSync(p.docker, 0o755)

  const client = linux.kovoClientsReady(home, 'kovo-vm', 'tcp://127.0.0.1:1')
  const engine = {
    docker: async args => {
      const [cmd, ...rest] = client.dockerArgv(args)
      const res = spawnSync(cmd, rest, {
        encoding: 'utf8',
        env: { PATH: process.env.PATH, HOME: home },
      })
      return { code: res.status ?? 1, stdout: res.stdout, stderr: res.stderr }
    },
  }
  const plan = { kind: 'planned', uses: new Map(), refs: [PRIVATE_REF] }
  const staged = await stageBaseImages(engine, {
    home: join(home, '.kovo'),
    project: 'app-a',
    plan,
    files: (await load('lab-client-files.mjs')).FILES_HERE,
  })

  // The pull must succeed (the later stubbed `save` is allowed to fail); a pull failure means the login was not seen.
  assert.ok(
    staged.kind === 'staged' || !/could not pull the base image/.test(staged.reason),
    `managed client did not see the user's registry login: ${staged.kind === 'failed' ? staged.reason : ''}`,
  )
})
