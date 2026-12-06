// HTML with escaping by default. Every interpolated value is escaped unless it is
// already SafeHtml (built by this tag), so evidence, alert text and model output can
// never become markup.

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHtml(value: unknown): string {
	return String(value ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]!);
}

export class SafeHtml {
	constructor(readonly value: string) {}
	toString(): string {
		return this.value;
	}
}

function render(value: unknown): string {
	if (value instanceof SafeHtml) return value.value;
	if (Array.isArray(value)) return value.map(render).join("");
	if (value === null || value === undefined || value === false) return "";
	return escapeHtml(value);
}

export function html(strings: TemplateStringsArray, ...values: unknown[]): SafeHtml {
	let out = strings[0] ?? "";
	values.forEach((value, i) => {
		out += render(value) + (strings[i + 1] ?? "");
	});
	return new SafeHtml(out);
}

/** A same-origin link from path segments, each percent-encoded. */
export function path(...segments: Array<string | number>): string {
	return `/${segments.map((s) => encodeURIComponent(String(s))).join("/")}`;
}

export function shortHash(hash: string | null | undefined): string {
	return hash ? `${hash.slice(0, 12)}…` : "–";
}

export function when(iso: string | null | undefined): string {
	return iso ? iso.replace("T", " ").replace(/\.\d+Z$/, "Z") : "–";
}
