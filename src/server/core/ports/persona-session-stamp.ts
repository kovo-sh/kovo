/**
 * Where one persona hop stands on the broker's own order, beside the last stretch in which the persona's session ended
 * unasked. Every hop answered inside the gap may have been served to nobody signed in.
 */
export interface PersonaSessionStamp {
  /** Broker counter when the hop was answered. */
  readonly answeredAt: number
  /** `null`: the account's check page never found the session over. */
  readonly gap: SessionGap | null
  /** The session was over when the hop was answered, or the hop is a served read that cleared the session cookie. */
  readonly isOver: boolean
}

/** After the last read that named the persona was sent, until its check page refused the session. */
export interface SessionGap {
  readonly after: number
  readonly until: number
}

export const isInSessionGap = (answeredAt: number, { after, until }: SessionGap): boolean =>
  answeredAt > after && answeredAt <= until
