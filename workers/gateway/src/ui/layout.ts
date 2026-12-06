// The page frame and the stylesheet. No JavaScript anywhere in the UI.
import { html, type SafeHtml } from "./html.ts";

export function page(title: string, content: SafeHtml, opts: { email?: string; status?: number } = {}): Response {
	const body = html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · SecOps harness</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header>
<a class="brand" href="/cases">SecOps harness</a>
<nav><a href="/cases">Cases</a> <a href="/cases/new">New Zero Wire case</a></nav>
${opts.email ? html`<span class="who">${opts.email}</span>` : ""}
</header>
<main>
${content}
</main>
</body>
</html>`;
	return new Response(body.value, { status: opts.status ?? 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

export function errorPage(status: number, title: string, message: string, email?: string): Response {
	return page(title, html`<h1>${title}</h1><p>${message}</p>`, { status, email });
}

export const STYLESHEET = `
:root { color-scheme: light dark; --fg: #1d1d1f; --bg: #fff; --muted: #6e6e73; --line: #d2d2d7; --warn: #b25000; --bad: #c00; --good: #1a7f37; --code: #f5f5f7; }
@media (prefers-color-scheme: dark) { :root { --fg: #f5f5f7; --bg: #111; --muted: #a1a1a6; --line: #333; --warn: #ff9f0a; --bad: #ff453a; --good: #32d74b; --code: #1c1c1e; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg); }
header { display: flex; gap: 1.5rem; align-items: center; padding: .75rem 1.5rem; border-bottom: 1px solid var(--line); }
header .brand { font-weight: 600; }
header .who { margin-left: auto; color: var(--muted); }
main { max-width: 72rem; margin: 0 auto; padding: 1.5rem; }
a { color: inherit; }
h1 { font-size: 1.5rem; } h2 { font-size: 1.15rem; margin-top: 2rem; border-bottom: 1px solid var(--line); padding-bottom: .25rem; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .35rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 500; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .25rem 1rem; }
dt { color: var(--muted); }
dd { margin: 0; }
pre { background: var(--code); padding: .75rem; overflow-x: auto; font-size: 13px; white-space: pre-wrap; word-break: break-all; }
code { font-size: 13px; }
.status-not_checked, .warn { color: var(--warn); font-weight: 600; }
.bad { color: var(--bad); } .good { color: var(--good); }
.banner { padding: .75rem 1rem; border: 1px solid var(--line); border-left-width: 4px; margin: 1rem 0; }
.banner.bad { border-left-color: var(--bad); } .banner.good { border-left-color: var(--good); }
.proposal { border: 1px solid var(--line); padding: 1rem; margin: 1rem 0; }
.diff .add { color: var(--good); } .diff .del { color: var(--bad); }
form.decide { display: flex; flex-wrap: wrap; gap: .5rem; align-items: end; margin-top: 1rem; }
form.stack { display: grid; gap: .75rem; max-width: 40rem; }
label { display: grid; gap: .25rem; }
input, textarea, button { font: inherit; padding: .4rem .6rem; }
button { cursor: pointer; }
.muted { color: var(--muted); }
`;
