// Structured JSON logs. Every line carries the case ID where there is one, so one
// case can be followed through all three Workers in Workers Logs.

export interface LogContext {
	caseId?: string;
	step?: string;
	proposalId?: string;
	worker?: string;
	[key: string]: unknown;
}

type Level = "debug" | "info" | "warn" | "error";

// Keys that must never reach a log line, whatever a caller passes.
const SECRET_KEYS = /token|secret|authorization|cookie|password|jwt|assertion|sig$|key$/i;

function scrub(ctx: LogContext): LogContext {
	const out: LogContext = {};
	for (const [k, v] of Object.entries(ctx)) out[k] = SECRET_KEYS.test(k) ? "[redacted]" : v;
	return out;
}

function emit(level: Level, message: string, ctx: LogContext = {}): void {
	const line = JSON.stringify({ level, message, ...scrub(ctx), at: new Date().toISOString() });
	if (level === "error") console.error(line);
	else if (level === "warn") console.warn(line);
	else console.log(line);
}

export const log = {
	debug: (message: string, ctx?: LogContext) => emit("debug", message, ctx),
	info: (message: string, ctx?: LogContext) => emit("info", message, ctx),
	warn: (message: string, ctx?: LogContext) => emit("warn", message, ctx),
	error: (message: string, ctx?: LogContext) => emit("error", message, ctx),
};

export function errorMessage(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}
