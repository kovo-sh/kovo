// SSH to the Kovo VM's guest (`linux-vm.mjs`): the keypair Kovo makes for it, and one command run in it.
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { exists, readOrNull, writeWhole } from './linux-vm-disk.mjs'

const SSH_HOST_ALIAS = 'kovo-vm'
/** Guest login: the guest is Kovo's own single-purpose VM, and Docker access is root-equivalent anyway. */
export const GUEST_USER = 'root'
export const SSH_TIMEOUT_MS = 30_000

/**
 * An unencrypted ed25519 keypair in OpenSSH formats (`openssh-key-v1` private key, `ssh-ed25519` public line).
 * @param {string} comment
 */
export function generateSshKeypair(comment) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const pub = Buffer.from(/** @type {string} */ (publicKey.export({ format: 'jwk' }).x), 'base64url')
  const seed = Buffer.from(/** @type {string} */ (privateKey.export({ format: 'jwk' }).d), 'base64url')
  const type = Buffer.from('ssh-ed25519')
  const pubBlob = Buffer.concat([sshString(type), sshString(pub)])
  const check = randomBytes(4)
  const section = Buffer.concat([
    check,
    check,
    sshString(type),
    sshString(pub),
    sshString(Buffer.concat([seed, pub])),
    sshString(Buffer.from(comment)),
  ])
  const padding = Buffer.from(Array.from({ length: (8 - (section.length % 8)) % 8 }, (_, i) => i + 1))
  const none = sshString(Buffer.from('none'))
  const body = Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    none,
    none,
    sshString(Buffer.alloc(0)),
    uint32(1),
    sshString(pubBlob),
    sshString(Buffer.concat([section, padding])),
  ])
  const b64 = body.toString('base64')
  const lines = Array.from({ length: Math.ceil(b64.length / 70) }, (_, i) => b64.slice(i * 70, i * 70 + 70))
  return {
    privateKey: `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`,
    publicKey: `ssh-ed25519 ${pubBlob.toString('base64')} ${comment}`,
  }
}

function sshString(buf) {
  return Buffer.concat([uint32(buf.length), buf])
}

function uint32(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n)
  return b
}

/** Keypair under `~/.kovo/vm`, generated once; returns the public line. */
export async function ensureKeypair(ctx, p) {
  const existing = await readOrNull(ctx, p.sshPub)
  if (existing !== null && (await exists(ctx, p.sshKey))) return existing.trim()
  const keys = generateSshKeypair('kovo-vm')
  await writeWhole(ctx, p.sshKey, keys.privateKey, 0o600)
  await writeWhole(ctx, p.sshPub, `${keys.publicKey}\n`, 0o644)
  return keys.publicKey
}

/** Options shared by every ssh call: Kovo's key and pinned host key only, never the user's ssh config. */
export function sshOptions(p, sshPort) {
  return [
    '-F', '/dev/null',
    '-i', p.sshKey,
    '-p', String(sshPort),
    '-o', 'IdentitiesOnly=yes',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=5',
    '-o', `UserKnownHostsFile=${p.knownHosts}`,
    // The first connection pins the guest's host key; the port is bound by our QEMU, so no one else can answer it.
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', `HostKeyAlias=${SSH_HOST_ALIAS}`,
    // INFO, ssh's default: "Connection closed by ..." (an sshd refusing or dropping us) is logged at INFO only.
    '-o', 'LogLevel=INFO',
  ]
}

/** `talk`: how Kovo answers what the command prints, for one that asks (`reply` of the runner). */
export function ssh(ctx, p, sshPort, remote, timeoutMs = SSH_TIMEOUT_MS, talk = {}) {
  return ctx.exec('ssh', [...sshOptions(p, sshPort), `${GUEST_USER}@127.0.0.1`, ...remote], { timeoutMs, ...talk })
}

/** @param {import('./linux-vm.mjs').ExecResult} r */
export function commandFailure(r) {
  const output = (r.stderr || r.stdout).trim()
  return output ? `exit ${r.code}: ${output}` : `exit ${r.code} with no output`
}
