/**
 * The email a booted lab's app sent, for `kovo lab mail` and for an account that signs in by mail: read from the records the lab's `kovo-ext` service saves on
 * every change (`lab-ext-service.ts`), never from a store of its own. It only reads the file, which is replaced
 * atomically, so it needs no lease and also answers while a scan holds the records.
 */
import { join } from 'node:path'
import { registerLabMailbox } from '../../core/ports/lab-mail.ts'
import type { MailBody, MockSmtpInbox } from './ext-mock-smtp.ts'
import { LAB_EXT_STATE_FILE, labExtDir } from './lab-ext-lease.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'

interface LabOf {
  readonly dataDir: string
  readonly projectId: string
}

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

/** The lab's catcher as last saved; null when no booted lab keeps records for the project. */
async function savedInbox(lab: LabOf): Promise<MockSmtpInbox | null> {
  const dir = await labExtDir(lab.dataDir, lab.projectId)
  if (dir === null) return null
  const { smtp } = await LabExternalServicesHost.load({
    statePath: join(dir, LAB_EXT_STATE_FILE),
    socketDir: dir,
    loopback: 'disabled',
    nowMs: Date.now,
  })
  return smtp
}

registerLabMailbox(lab => {
  const saved = async () => {
    const smtp = await savedInbox(lab)
    if (smtp === null)
      throw new Error("the lab's mail catcher has no records: boot the lab with kovo lab boot")
    return { smtp, all: smtp.list({}).reverse() }
  }
  return {
    newestId: async () => (await saved()).all[0]?.seq ?? 0,
    after: async id => {
      const { smtp, all } = await saved()
      return all
        .filter(({ seq }) => seq > id)
        .map(({ seq, rcptTo }) => ({
          ...{ id: seq, to: rcptTo },
          ...{ links: smtp.extractLinks(seq), lines: smtp.textLines(seq) },
        }))
    },
  }
})

export async function readLabMail(input: {
  readonly dataDir: string
  readonly projectId: string
  /** Only messages to this address; null for every message. */
  readonly to: string | null
  readonly latest: boolean
}): Promise<LabMail> {
  const smtp = await savedInbox(input)
  if (smtp === null) return { kind: 'none' }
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
