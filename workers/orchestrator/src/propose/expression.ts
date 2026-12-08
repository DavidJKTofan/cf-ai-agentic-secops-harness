// Safe building blocks for rule expressions. Every value that reaches an expression
// passes a strict format first, and quote() refuses anything that could close the
// string it sits in. Values never come from a model unvalidated, but this is the last
// line: even a value that slipped past validation cannot change the expression.
//
// Paths are matched two ways, on purpose:
// - Rules that tighten protection (T1, T2) match broadly, so trivial variants of the path
//   cannot slip past: case is ignored, and an exact path also matches with a trailing slash.
// - Rules that loosen protection (T4) match narrowly: one exact path, case-sensitive.
import { EXACT_PATH, HOSTNAME, JA4, SAFE_PATH } from "@secops/shared";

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

/** Whether the harness reads `path` as a prefix: it ends with "/" below the root. */
export const isPrefixPath = (path: string) => path !== "/" && path.endsWith("/");

/**
 * One path, for a rule that tightens protection: a prefix match when it ends with "/"
 * below the root ("/api/" covers "/API/login"), otherwise the path with or without a
 * trailing slash, ignoring case. "/" alone is always exact: as a prefix it would match
 * every request on the zone, and evidence names it for the home page only.
 */
export function tightPathExpr(path: string): string {
	quote(path, SAFE_PATH);
	if (path === "/") return `http.request.uri.path eq "/"`;
	const lower = path.toLowerCase();
	if (isPrefixPath(path)) return `starts_with(lower(http.request.uri.path), ${quote(lower, SAFE_PATH)})`;
	return `lower(http.request.uri.path) in {${quote(lower, SAFE_PATH)} ${quote(`${lower}/`, SAFE_PATH)}}`;
}

/** One exact path, case-sensitive, for a rule that loosens protection. Refuses a prefix. */
export function exactPathExpr(path: string): string {
	if (isPrefixPath(path)) throw new ExpressionError(`path ${JSON.stringify(path.slice(0, 80))} is a prefix; an exception names one exact path`);
	return `http.request.uri.path eq ${quote(path, EXACT_PATH)}`;
}

export function hostExpr(host: string): string {
	return `http.host eq ${quote(host, HOSTNAME)}`;
}

export function ja4Expr(fingerprint: string): string {
	return `cf.bot_management.ja4 eq ${quote(fingerprint, JA4)}`;
}
