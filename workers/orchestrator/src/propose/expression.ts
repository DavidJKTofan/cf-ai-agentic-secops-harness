// Safe building blocks for rule expressions. Every value that reaches an expression
// passes a strict format first, and quote() refuses anything that could close the
// string it sits in. Values never come from a model unvalidated, but this is the last
// line: even a value that slipped past validation cannot change the expression.
import { JA4, SAFE_PATH } from "@secops/shared";

export class ExpressionError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ExpressionError";
	}
}

/** Characters allowed inside a quoted string in a rule expression. */
const QUOTABLE = /^[A-Za-z0-9._~\-/]+$/;

/** Quotes a value for the Rules language after checking it against `format`. */
export function quote(value: string, format: RegExp): string {
	if (typeof value !== "string" || !format.test(value) || !QUOTABLE.test(value)) {
		throw new ExpressionError(`value ${JSON.stringify(String(value).slice(0, 80))} is not allowed in an expression`);
	}
	return `"${value}"`;
}

/**
 * One path: a prefix match when it ends with "/" below the root ("/api/" covers
 * "/api/login"), an exact match otherwise. "/" alone is always exact: as a prefix it would
 * match every request on the zone, and evidence names it for the home page only.
 */
export function pathExpr(path: string): string {
	const quoted = quote(path, SAFE_PATH);
	return path !== "/" && path.endsWith("/") ? `starts_with(http.request.uri.path, ${quoted})` : `http.request.uri.path eq ${quoted}`;
}

export function ja4Expr(fingerprint: string): string {
	return `cf.bot_management.ja4 eq ${quote(fingerprint, JA4)}`;
}
