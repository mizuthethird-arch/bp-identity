/**
 * Whole seconds from `from` until `until`, never less than 1. This is the Retry-After value
 * a 429 sends back, so a client that waits that long is not refused for the same reason.
 */
export function secondsBetween(from: Date, until: Date): number {
  return Math.max(1, Math.ceil((until.getTime() - from.getTime()) / 1000));
}
