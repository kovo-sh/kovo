/**
 * The email a booted lab's app sent, for `kovo lab mail`: read from the records the lab's `kovo-ext` service saves on
 * every change (`lab-ext-service.ts`), never from a store of its own. It only reads the file, which is replaced
 * atomically, so it needs no lease and also answers while a scan holds the records.
 */
import { join } from 'node:path'
import type { MailBody } from './ext-mock-smtp.ts'
import { LAB_EXT_STATE_FILE, labExtDir } from './lab-ext-lease.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'

interface LabMailMessage {
  readonly id: number
  readonly from: string
  readonly to: readonly string[]
  readonly subject: string
  /** ISO 8601. */
  readonly receivedAt: string
  /** Every http(s) link a reader could open, in document order (`MockSmtpInbox.extractLinks`). */
  readonly links: readonly string[]
}

type LabMail =
  /** No booted lab keeps records for this project. */
  | { readonly kind: 'none' }
  | {
      readonly kind: 'listed'
      /** Newest first. */
      readonly messages: readonly LabMailMessage[]
      /** Messages to anyone that the catcher dropped to stay within its capture budget. */
      readonly dropped: number
    }
  /** The newest message, with its text (null when it has none). */
  | { readonly kind: 'latest'; readonly message: LabMailMessage; readonly body: MailBody | null }

export async function readLabMail(input: {
  readonly dataDir: string
  readonly projectId: string
  /** Only messages to this address; null for every message. */
  readonly to: string | null
  readonly latest: boolean
}): Promise<LabMail> {
  const dir = await labExtDir(input.dataDir, input.projectId)
  if (dir === null) return { kind: 'none' }
  const { smtp } = await LabExternalServicesHost.load({
    statePath: join(dir, LAB_EXT_STATE_FILE),
    socketDir: dir,
    loopback: 'disabled',
    nowMs: Date.now,
  })
  const messages = smtp
    .list(input.to === null ? {} : { to: input.to })
    .reverse()
    .map(mail => ({
      id: mail.seq,
      from: mail.mailFrom,
      to: mail.rcptTo,
      subject: mail.subject,
      receivedAt: new Date(mail.receivedAtMs).toISOString(),
      links: smtp.extractLinks(mail.seq),
    }))
  const [newest] = messages
  if (input.latest && newest !== undefined)
    return { kind: 'latest', message: newest, body: smtp.bodyText(newest.id) }
  return { kind: 'listed', messages, dropped: smtp.telemetry().evictedEntries }
}
