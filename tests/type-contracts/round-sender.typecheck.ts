/**
 * Compile-time suite for who sent a hop of a proof round (type-only; never executed). A `switch` over the sender must
 * answer all four cases; the complete one beside it shows that the check itself compiles.
 */
import type { Sender } from '../../src/server/verify/coding-prove/projector/round-hops.ts'

export function complete(sender: Sender): boolean {
  switch (sender) {
    case 'nobody':
      return true
    case 'unnamed_credential':
    case 'named':
    case 'unread':
      return false
    default: {
      const rest: never = sender
      return rest
    }
  }
}

export function withoutNobody(sender: Sender): boolean {
  switch (sender) {
    case 'unnamed_credential':
    case 'named':
    case 'unread':
      return false
    default: {
      // @ts-expect-error `nobody` is unanswered
      const rest: never = sender
      return rest
    }
  }
}

export function withoutUnnamedCredential(sender: Sender): boolean {
  switch (sender) {
    case 'nobody':
    case 'named':
    case 'unread':
      return false
    default: {
      // @ts-expect-error `unnamed_credential` is unanswered
      const rest: never = sender
      return rest
    }
  }
}

export function withoutNamed(sender: Sender): boolean {
  switch (sender) {
    case 'nobody':
    case 'unnamed_credential':
    case 'unread':
      return false
    default: {
      // @ts-expect-error `named` is unanswered
      const rest: never = sender
      return rest
    }
  }
}

export function withoutUnread(sender: Sender): boolean {
  switch (sender) {
    case 'nobody':
    case 'unnamed_credential':
    case 'named':
      return false
    default: {
      // @ts-expect-error `unread` is unanswered
      const rest: never = sender
      return rest
    }
  }
}
