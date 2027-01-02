/** How much a page's client frames can have told the app (`layer: boundary`): their size, never what a search finds in them. */
export interface SentMessages {
  readonly bytes: number
  /** The one text message every frame so far repeated (`null`: they differ, or one was binary). */
  readonly repeated: { readonly text: string; readonly byteLength: number } | null
}

/** One client frame (`text` `null`: binary). */
export const sentMessage = (text: string | null, byteLength: number): SentMessages => ({
  bytes: byteLength,
  repeated: text === null ? null : { text, byteLength },
})

/** `next` sent after `sent` (`undefined`: nothing was). */
export function sentAfter(sent: SentMessages | undefined, next: SentMessages): SentMessages {
  if (sent === undefined) return next
  const alike = sent.repeated !== null && sent.repeated.text === next.repeated?.text
  return { bytes: sent.bytes + next.bytes, repeated: alike ? sent.repeated : null }
}

/** The bytes the app can have learned from them: repeats of one message say no more than it does. */
export const toldBytes = ({ bytes, repeated }: SentMessages): number =>
  repeated?.byteLength ?? bytes
