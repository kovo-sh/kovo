// The copy of the app's code in the Kovo server, which white-box runs read.
import { basename } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { lastLine } from './lab-network.mjs'
import { listRepoFiles, repoTar } from './lab-repo-copy.mjs'

/** Server data volume layout read by white-box runs: `<KOVO_DATA_DIR>/repos/<projectId>/<owner>/<repo>`. */
const SERVER_REPOS_DIR = '/data/repos'
const REPO_OWNER_DIR = 'local'

/**
 * Replace `/data/repos/<projectId>` with a fresh snapshot owned by the server user.
 * @returns {Promise<{ kind: 'copied', files: number } | { kind: 'failed', reason: string }>}
 */
export async function copyRepo(ctx, engine, id, repoDir, projectId) {
  const listed = await listRepoFiles(repoDir, args => ctx.runner('git', args, {}))
  if (listed.kind === 'failed') return { kind: 'failed', reason: redactText(listed.reason) }
  const uid = await engine.docker(['exec', id, 'id', '-u'])
  const gid = await engine.docker(['exec', id, 'id', '-g'])
  if (
    uid.code !== 0 ||
    gid.code !== 0 ||
    !/^\d+$/.test(uid.stdout.trim()) ||
    !/^\d+$/.test(gid.stdout.trim())
  ) {
    return { kind: 'failed', reason: 'Kovo could not read its server user id to copy the code.' }
  }
  const dest = `${SERVER_REPOS_DIR}/${projectId}`
  for (const args of [
    ['rm', '-rf', dest],
    ['mkdir', '-p', `${dest}/${REPO_OWNER_DIR}`],
  ]) {
    const res = await engine.docker(['exec', id, ...args])
    if (res.code !== 0)
      return { kind: 'failed', reason: `Kovo could not prepare ${dest}: ${lastLine(res)}` }
  }
  const prefix =
    basename(repoDir)
      .replace(/[^A-Za-z0-9_.-]/g, '_')
      .replace(/^\.+/, '_')
      .slice(0, 128) || 'app'
  const tar = repoTar(repoDir, listed.files, {
    prefix,
    uid: Number(uid.stdout.trim()),
    gid: Number(gid.stdout.trim()),
  })
  // Without `-a`: the tar names the owner already, and for `-a` an older Docker (seen on 26.1.5) looks the container's user up in
  // the user list of the computer it runs on, and fails when it is not there.
  const res = await engine.docker(['cp', '-', `${id}:${dest}/${REPO_OWNER_DIR}`], {
    input: tar,
  })
  if (res.code !== 0)
    return { kind: 'failed', reason: `Copying the code into Kovo failed: ${lastLine(res)}` }
  return { kind: 'copied', files: listed.files.length }
}
