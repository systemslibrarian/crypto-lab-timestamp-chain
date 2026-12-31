/** Times are ISO 8601 UTC strings on a simulated clock; nothing reads the real clock. */
export const EPOCH = Date.parse('2027-03-01T00:00:00Z');
export const HOUR = 3_600_000;
/** The time `n` hours after 00:00 UTC on 1 March 2027. */
export const hour = (n: number): string => new Date(EPOCH + n * HOUR).toISOString().replace('.000Z', 'Z');
export const ms = (iso: string): number => Date.parse(iso);
export const before = (a: string, b: string): boolean => ms(a) < ms(b);
/** "09:00" for times on the first day, else the date. */
export const clock = (iso: string): string => (iso.startsWith('2027-03-01') ? iso.slice(11, 16) : iso.slice(0, 10));
