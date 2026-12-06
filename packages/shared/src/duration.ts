// Workflow durations such as "1 hour" or "24 hours", read from variables.
// Validated once, so a typo in configuration fails loudly instead of at step.sleep().

const UNITS = {
	second: 1_000,
	minute: 60_000,
	hour: 3_600_000,
	day: 86_400_000,
	week: 604_800_000,
} as const;

type Unit = keyof typeof UNITS;
export type DurationString = `${number} ${Unit}` | `${number} ${Unit}s`;

const DURATION = /^(\d{1,4}) (second|minute|hour|day|week)s?$/;

export function parseDuration(value: string): { text: DurationString; ms: number } {
	const m = DURATION.exec(value.trim());
	if (!m) throw new Error(`invalid duration: ${JSON.stringify(value)} (expected e.g. "1 hour")`);
	const n = Number(m[1]);
	const unit = m[2] as Unit;
	if (n <= 0) throw new Error(`duration must be positive: ${value}`);
	return { text: `${n} ${unit}${n === 1 ? "" : "s"}` as DurationString, ms: n * UNITS[unit] };
}

/** Workflow step timeouts must stay at 30 minutes or less; waits use waitForEvent instead. */
export function assertMaxDuration(value: string, maxMs: number): DurationString {
	const d = parseDuration(value);
	if (d.ms > maxMs) throw new Error(`duration ${value} exceeds the maximum of ${maxMs} ms`);
	return d.text;
}
