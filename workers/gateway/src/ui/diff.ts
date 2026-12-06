// A line diff between the rule as it is and the rule as proposed, so the approver sees
// exactly what changes. Plain LCS: rule bodies are small.
import { html, type SafeHtml } from "./html.ts";

export interface DiffLine {
	op: " " | "+" | "-";
	text: string;
}

const MAX_LINES = 400;

/** Pretty-prints JSON for display; anything else is shown as it is. */
export function prettyJson(value: string | null): string {
	if (value === null) return "";
	try {
		return JSON.stringify(JSON.parse(value), null, 2);
	} catch {
		return value;
	}
}

export function lineDiff(before: string, after: string): DiffLine[] {
	const a = before === "" ? [] : before.split("\n");
	const b = after === "" ? [] : after.split("\n");
	if (a.length > MAX_LINES || b.length > MAX_LINES) {
		return [...a.map((text) => ({ op: "-" as const, text })), ...b.map((text) => ({ op: "+" as const, text }))];
	}
	// lcs[i][j]: length of the longest common subsequence of a[i..] and b[j..].
	const lcs = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
	for (let i = a.length - 1; i >= 0; i--) {
		for (let j = b.length - 1; j >= 0; j--) {
			lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!);
		}
	}
	const out: DiffLine[] = [];
	let i = 0;
	let j = 0;
	while (i < a.length && j < b.length) {
		if (a[i] === b[j]) {
			out.push({ op: " ", text: a[i]! });
			i++;
			j++;
		} else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) {
			out.push({ op: "-", text: a[i++]! });
		} else {
			out.push({ op: "+", text: b[j++]! });
		}
	}
	while (i < a.length) out.push({ op: "-", text: a[i++]! });
	while (j < b.length) out.push({ op: "+", text: b[j++]! });
	return out;
}

export function renderDiff(before: string | null, after: string): SafeHtml {
	const lines = lineDiff(prettyJson(before), prettyJson(after));
	const cls = { " ": "", "+": "add", "-": "del" } as const;
	return html`<pre class="diff">${lines.map((l) => html`<span class="${cls[l.op]}">${l.op} ${l.text}</span>\n`)}</pre>`;
}
