// @linux-only: every case is about Kovo's Linux sandbox
// `kovo doctor` on a computer whose Kovo VM does not run: what is on the disk decides the row, through the real runtime. The VM is
// gone, only Kovo's docker, compose or buildx is damaged, or the VM itself does not start: three rows, each with its own advice.
// Hermetic: a temp home, and shell scripts as the three programs, run for real; the network is off.
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import test from 'node:test'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { fail, sleep } from './helpers/kovo-vm-computer.mjs'

const onLinux = { skip: process.platform === 'linux' ? false : "Kovo's Linux sandbox" }

/** Like the real client, it does not know a plugin that does not run. */
const DOCKER = `#!/bin/sh
case "$1" in
  --version) echo 'Docker version 29' ;;
  compose|buildx) said=$("$DOCKER_CONFIG/cli-plugins/docker-$1" version 2>/dev/null) && [ -n "$said" ] && echo "$said" ;;
  *) exit 1 ;;
esac
`
const PLUGIN = '#!/bin/sh\necho v1\n'

function put(file, bytes) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, bytes)
  chmodSync(file, 0o755)
}

/** A computer on which Kovo was set up in its VM, which is off: the VM's disk and the three programs are there, and work. */
function vmComputer(t) {
  const h = harness(t)
  const homedir = dirname(h.home)
  saveSetupState(h.home, { ...initialSetupState(0), runtime: { setting: 'vm', engine: 'vm' } })
  const { disk } = vmPaths(homedir)
  const programs = linuxPaths(homedir, {})
  put(disk, 'qcow2 with the database')
  put(programs.docker, DOCKER)
  put(programs.compose, PLUGIN)
  put(programs.buildx, PLUGIN)
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('this computer is offline')
  })
  /** The rows of `kovo doctor`, by id. Only Kovo's own programs run. */
  const doctor = async () => {
    const out = await h.cli(['doctor', '--json'], {
      runner: async (cmd, args, options) =>
        args.includes(programs.docker) ? defaultRunner(cmd, args, options) : fail(''),
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      sleep,
    })
    return Object.fromEntries(JSON.parse(out.stdout).data.checks.map(row => [row.id, row]))
  }
  return { disk, programs, doctor }
}

const DAMAGE = {
  missing: file => rmSync(file),
  empty: file => put(file, ''),
  'cut off': file => put(file, readFileSync('/bin/sh').subarray(0, 4096)),
}

for (const program of ['docker', 'compose', 'buildx']) {
  for (const [what, damage] of Object.entries(DAMAGE)) {
    test(
      `Kovo's ${program} is ${what} and the VM's disk is there: the doctor says that the data is safe`,
      onLinux,
      async t => {
        const pc = vmComputer(t)
        damage(pc.programs[program])
        const { docker, compose, buildx } = await pc.doctor()
        assert.equal(docker.status, 'FAIL')
        assert.match(
          docker.detail,
          /^Programs .*\(docker, compose or buildx\) are missing or damaged/,
        )
        assert.match(docker.detail, /its data is still there/)
        assert.match(
          docker.hint,
          /`kovo setup --json`: it puts the programs back and keeps the data/,
        )
        assert.doesNotMatch(docker.detail, /VM does not work|no longer on this computer/)
        // The rows of the plugins send to the one row that names the cause.
        for (const row of [compose, buildx]) assert.match(row?.hint ?? '', /"Docker CLI & daemon"/)
        assert.equal(readFileSync(pc.disk, 'utf8'), 'qcow2 with the database')
      },
    )
  }
}

test(
  "the VM's disk is gone: the doctor says so, whether or not the programs are there",
  onLinux,
  async t => {
    const pc = vmComputer(t)
    rmSync(pc.disk)
    for (const arrange of [() => {}, () => rmSync(pc.programs.compose)]) {
      arrange()
      const { docker } = await pc.doctor()
      assert.equal(docker.detail, "Kovo's VM is no longer on this computer.")
      assert.match(docker.hint, /kovo setup --json/)
    }
  },
)

test(
  'the disk and the programs are there and the VM does not start: the doctor gives the reason',
  onLinux,
  async t => {
    const { docker } = await vmComputer(t).doctor()
    assert.match(docker.detail, /^Kovo's VM does not work\. .*this computer is offline/s)
    assert.match(docker.hint, /it starts Kovo's VM, or says what to do/)
    assert.doesNotMatch(docker.detail, /missing or damaged|no longer on this computer/)
  },
)
