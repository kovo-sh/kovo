// `kovo upgrade --back` removes Kovo's copies from its WSL distro, only while the drive of the Kovo home is not attached there. WSL's own
// `/mnt/wsl` and `/mnt/wslg` are in every distro, and are not the drive W:.
// Hermetic: the real script runs under a real `sh`, with a file for `/proc/mounts` and a temp folder for the disk of the distro.
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import test from 'node:test'
import { takeHome } from '../packages/cli/src/runtime/windows-files.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const POSIX = { skip: process.platform === 'win32' }
const OWN_MOUNTS = [
  '/dev/sdc / ext4 rw,relatime 0 0',
  'none /mnt/wsl tmpfs rw,relatime 0 0',
  'none /mnt/wslg tmpfs rw,relatime 0 0',
]

/** Take the Kovo home on `drive` out of a distro with these mounts. */
async function take(t, drive, mounts) {
  const disk = mkdtempSync(join(tmpdir(), 'kovo-distro-'))
  t.after(() => rmSync(disk, { recursive: true, force: true }))
  const put = (file, text) => {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, text)
  }
  const table = join(disk, 'mounts')
  put(table, `${[...OWN_MOUNTS, ...mounts].join('\n')}\n`)
  // Only the table of mounts tells here.
  const mountpoint = join(disk, 'bin', 'mountpoint')
  put(mountpoint, '#!/bin/sh\nexit 1\n')
  chmodSync(mountpoint, 0o755)
  const there = `/mnt/${drive.toLowerCase()}/Users/tom/.kovo`
  const copy = join(disk, there, 'docker-compose.yml')
  put(copy, 'services: {}\n')
  const exec = (_cmd, args) => {
    const [shell, ...words] = args.slice(args.indexOf('--exec') + 1)
    assert.ok(words[1].includes('/proc/mounts'))
    const inside = words.map(word =>
      word === there ? join(disk, there) : word.replaceAll('/proc/mounts', `'${table}'`),
    )
    const env = { ...process.env, PATH: `${join(disk, 'bin')}${delimiter}${process.env.PATH}` }
    return defaultRunner(shell, inside, { env })
  }
  const result = await takeHome({ exec }, `${drive}:\\Users\\tom\\.kovo`)
  return { result, isLeft: existsSync(copy) }
}

for (const drive of ['W', 'C'])
  test(
    `the copies of a Kovo home on ${drive}: go while only WSL's own mounts are there`,
    POSIX,
    async t => {
      const { result, isLeft } = await take(t, drive, [])
      assert.equal(result.code, 0, result.stderr)
      assert.equal(isLeft, false)
    },
  )

for (const at of ['/mnt/w', '/mnt/w/Users'])
  test(`nothing of a Kovo home on W: goes while ${at} is attached`, POSIX, async t => {
    const { result, isLeft } = await take(t, 'W', [`drvfs ${at} 9p rw,noatime 0 0`])
    assert.equal(result.code, 1)
    assert.match(result.stderr, /\/mnt\/w is attached/)
    assert.equal(isLeft, true)
  })
