// The page frame and the stylesheet. No JavaScript anywhere in the UI: the menu is a
// <details> disclosure, collapsible sections are <details>, and pages that are still
// changing reload themselves with <meta http-equiv="refresh">, which needs no script and
// which the Content Security Policy does not restrict.
import { html, type SafeHtml } from "./html.ts";

export type NavKey = "cases" | "new" | "glossary";

export interface PageOptions {
	email?: string;
	status?: number;
	/** Which navigation item is current. */
	nav?: NavKey;
	/** Reload the page after this many seconds, while something on it is still in progress. */
	refreshSeconds?: number;
}

const NAV: Array<{ key: NavKey; href: string; label: string }> = [
	{ key: "cases", href: "/cases", label: "Cases" },
	{ key: "new", href: "/cases/new", label: "New Zero Wire case" },
	{ key: "glossary", href: "/glossary", label: "Glossary" },
];

const SHIELD = html`<svg class="logo" viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" focusable="false"><path fill="currentColor" d="M12 2 4 5v6c0 5.25 3.4 10.15 8 11.5 4.6-1.35 8-6.25 8-11.5V5l-8-3Zm0 2.15 6 2.25V11c0 4.2-2.6 8.15-6 9.4-3.4-1.25-6-5.2-6-9.4V6.4l6-2.25Zm-1 4.85v4.6l-1.8-1.8-1.4 1.4 4.2 4.2 5.2-5.2-1.4-1.4-3.8 3.8V9h-1Z"/></svg>`;

function navLinks(current: NavKey | undefined): SafeHtml {
	return html`${NAV.map((n) => html`<a href="${n.href}"${n.key === current ? html` aria-current="page"` : ""}>${n.label}</a>`)}`;
}

export function page(title: string, content: SafeHtml, opts: PageOptions = {}): Response {
	const refresh = opts.refreshSeconds && opts.refreshSeconds > 0 ? Math.round(opts.refreshSeconds) : null;
	const body = html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
${refresh ? html`<meta http-equiv="refresh" content="${refresh}">` : ""}
<title>${title} · SecOps harness</title>
<link rel="stylesheet" href="/style.css?v=${STYLE_VERSION}">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
<div class="top-inner">
<a class="brand" href="/cases">${SHIELD}<span>SecOps harness</span></a>
<nav class="nav-inline" aria-label="Main">${navLinks(opts.nav)}</nav>
${opts.email ? html`<span class="who" title="Signed in through Cloudflare Access">${opts.email}</span>` : ""}
<details class="nav-menu">
<summary aria-label="Menu"><span class="burger" aria-hidden="true"></span><span class="menu-label">Menu</span></summary>
<nav aria-label="Main (menu)">${navLinks(opts.nav)}${opts.email ? html`<span class="who-menu">${opts.email}</span>` : ""}</nav>
</details>
</div>
</header>
<main id="main">
${content}
</main>
<footer class="foot"><div class="foot-inner">Evidence-grounded SecOps harness · nothing changes on a zone without a signed approval · <a href="/glossary">Glossary</a></div></footer>
</body>
</html>`;
	return new Response(body.value, { status: opts.status ?? 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

export function errorPage(status: number, title: string, message: string, email?: string): Response {
	return page(title, html`<h1>${title}</h1><div class="card"><p>${message}</p><p><a href="/cases">Back to cases</a></p></div>`, { status, email });
}

export const STYLESHEET = `
:root {
	color-scheme: light dark;
	--fg: #1b1f24; --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f0f2f5; --muted: #5f6b7a; --line: #dde1e6;
	--accent: #f38020; --accent-fg: #ffffff; --link: #0b62c4;
	--info: #0b62c4; --info-bg: #e7f0fb; --warn: #9a5b00; --warn-bg: #fdf3e2; --bad: #b42318; --bad-bg: #fdecea; --good: #1a7f37; --good-bg: #e8f5ec;
	--neutral-bg: #eef0f3; --code: #f3f4f6; --shadow: 0 1px 2px rgb(16 24 40 / 6%), 0 1px 3px rgb(16 24 40 / 8%);
	--radius: 10px; --maxw: 78rem; --gutter: clamp(1rem, 3vw, 2rem);
	--mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
@media (prefers-color-scheme: dark) {
	:root {
		--fg: #e6e9ee; --bg: #0f1217; --surface: #161a21; --surface-2: #1d222b; --muted: #9aa4b2; --line: #2a313c;
		--link: #6cb0ff; --info: #6cb0ff; --info-bg: #13253d; --warn: #f5b454; --warn-bg: #2e2312; --bad: #ff7b72; --bad-bg: #331618; --good: #56d364; --good-bg: #12291a;
		--neutral-bg: #222833; --code: #11151b; --shadow: 0 1px 2px rgb(0 0 0 / 40%);
	}
}
* { box-sizing: border-box; }
html { font-size: 100%; -webkit-text-size-adjust: 100%; }
body { margin: 0; font: 0.9375rem/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: var(--fg); background: var(--bg); min-height: 100vh; display: flex; flex-direction: column; }
a { color: var(--link); text-underline-offset: 2px; }
a:hover { text-decoration-thickness: 2px; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
.skip { position: absolute; left: -999px; top: 0; background: var(--surface); padding: .5rem 1rem; z-index: 10; }
.skip:focus { left: 1rem; top: .5rem; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }

/* Header and navigation */
header.top { position: sticky; top: 0; z-index: 5; background: var(--surface); border-bottom: 1px solid var(--line); box-shadow: var(--shadow); }
.top-inner { max-width: var(--maxw); margin: 0 auto; padding: .6rem var(--gutter); display: flex; align-items: center; gap: 1.25rem; }
.brand { display: inline-flex; align-items: center; gap: .5rem; font-weight: 650; color: var(--fg); text-decoration: none; white-space: nowrap; }
.brand .logo { color: var(--accent); }
.nav-inline { display: flex; gap: .25rem; }
.nav-inline a, .nav-menu nav a { color: var(--fg); text-decoration: none; padding: .4rem .7rem; border-radius: 8px; }
.nav-inline a:hover, .nav-menu nav a:hover { background: var(--surface-2); }
.nav-inline a[aria-current="page"], .nav-menu nav a[aria-current="page"] { background: var(--surface-2); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
.who { margin-left: auto; color: var(--muted); font-size: .85rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 22rem; }
.nav-menu { display: none; margin-left: auto; position: relative; }
.nav-menu summary { list-style: none; cursor: pointer; display: inline-flex; align-items: center; gap: .5rem; padding: .45rem .7rem; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); }
.nav-menu summary::-webkit-details-marker { display: none; }
.burger, .burger::before, .burger::after { display: block; width: 18px; height: 2px; background: currentColor; border-radius: 2px; position: relative; }
.burger::before, .burger::after { content: ""; position: absolute; left: 0; }
.burger::before { top: -6px; } .burger::after { top: 6px; }
.nav-menu[open] .burger { background: transparent; }
.nav-menu[open] .burger::before { top: 0; transform: rotate(45deg); }
.nav-menu[open] .burger::after { top: 0; transform: rotate(-45deg); }
.nav-menu nav { position: absolute; right: 0; top: calc(100% + .4rem); min-width: 15rem; display: grid; gap: .15rem; padding: .5rem; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: 0 8px 24px rgb(0 0 0 / 18%); }
.who-menu { color: var(--muted); font-size: .8rem; padding: .5rem .7rem 0; border-top: 1px solid var(--line); margin-top: .25rem; overflow-wrap: anywhere; }

main { flex: 1; width: 100%; max-width: var(--maxw); margin: 0 auto; padding: 1.5rem var(--gutter) 3rem; }
.foot { border-top: 1px solid var(--line); color: var(--muted); font-size: .8rem; }
.foot-inner { max-width: var(--maxw); margin: 0 auto; padding: 1rem var(--gutter); }

/* Type */
h1 { font-size: clamp(1.3rem, 1.1rem + 1vw, 1.75rem); line-height: 1.25; margin: .25rem 0 1rem; overflow-wrap: anywhere; }
h2 { font-size: 1.1rem; margin: 2rem 0 .75rem; display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; }
h3 { font-size: 1rem; margin: 0 0 .5rem; }
.muted { color: var(--muted); }
.small { font-size: .85rem; }
code, pre, .mono { font-family: var(--mono); font-size: .82rem; }
code { overflow-wrap: anywhere; }
.page-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .75rem 1rem; margin-bottom: 1rem; }
.page-head h1 { margin: 0; }
.crumbs { font-size: .85rem; margin-bottom: .25rem; }

/* Surfaces */
.card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); padding: 1rem 1.25rem; box-shadow: var(--shadow); margin: 0 0 1rem; }
.card > :first-child { margin-top: 0; } .card > :last-child { margin-bottom: 0; }
.grid-2 { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(min(100%, 22rem), 1fr)); }
.banner { padding: .75rem 1rem; border: 1px solid var(--line); border-left-width: 4px; border-radius: 8px; margin: 1rem 0; background: var(--surface); }
.banner.bad { border-left-color: var(--bad); background: var(--bad-bg); } .banner.good { border-left-color: var(--good); background: var(--good-bg); }
.banner.info { border-left-color: var(--info); background: var(--info-bg); } .banner.warn { border-left-color: var(--warn); background: var(--warn-bg); }

/* Badges */
.badge { display: inline-flex; align-items: center; gap: .35rem; padding: .1rem .55rem; border-radius: 999px; font-size: .78rem; font-weight: 600; line-height: 1.6; white-space: nowrap; background: var(--neutral-bg); color: var(--fg); border: 1px solid transparent; }
.badge.info { background: var(--info-bg); color: var(--info); } .badge.warn { background: var(--warn-bg); color: var(--warn); }
.badge.bad { background: var(--bad-bg); color: var(--bad); } .badge.good { background: var(--good-bg); color: var(--good); }
.badge.outline { background: transparent; border-color: var(--line); color: var(--muted); font-weight: 500; }
.warn { color: var(--warn); } .bad { color: var(--bad); } .good { color: var(--good); }
.status-not_checked { color: var(--warn); font-weight: 600; }

/* Loading */
.spinner { width: .9em; height: .9em; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; display: inline-block; flex: none; animation: spin .8s linear infinite; vertical-align: -.1em; }
@keyframes spin { to { transform: rotate(360deg); } }
.pulse { width: .55em; height: .55em; border-radius: 50%; background: currentColor; display: inline-block; animation: pulse 1.4s ease-in-out infinite; }
@keyframes pulse { 0%, 100% { opacity: .35; } 50% { opacity: 1; } }
.skeleton { display: grid; gap: .55rem; }
.skeleton span { display: block; height: .8rem; border-radius: 6px; background: linear-gradient(90deg, var(--surface-2) 0%, var(--line) 50%, var(--surface-2) 100%); background-size: 200% 100%; animation: shimmer 1.4s ease-in-out infinite; }
.skeleton span:nth-child(2) { width: 85%; } .skeleton span:nth-child(3) { width: 65%; }
@keyframes shimmer { from { background-position: 200% 0; } to { background-position: -200% 0; } }
.live { display: inline-flex; align-items: center; gap: .4rem; font-size: .8rem; color: var(--info); }
progress.bar { appearance: none; -webkit-appearance: none; display: block; width: 100%; height: 6px; border: 0; border-radius: 999px; background: var(--surface-2); overflow: hidden; margin: .25rem 0 .75rem; color: var(--info); }
progress.bar::-webkit-progress-bar { background: var(--surface-2); border-radius: 999px; }
progress.bar::-webkit-progress-value { background: var(--info); border-radius: 999px; transition: width .4s; }
progress.bar::-moz-progress-bar { background: var(--info); border-radius: 999px; }
.flush { margin-top: 0; }
.sub { display: block; }
@media (prefers-reduced-motion: reduce) { .spinner, .pulse, .skeleton span { animation: none; } }

/* Progress stepper */
.steps { list-style: none; margin: .25rem 0 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .5rem; counter-reset: step; }
.steps li { position: relative; padding: .6rem .75rem; border-radius: 8px; border: 1px solid var(--line); background: var(--surface-2); font-size: .85rem; }
.steps li .step-name { display: flex; align-items: center; gap: .45rem; font-weight: 600; }
.steps li .step-detail { color: var(--muted); font-size: .78rem; margin-top: .15rem; overflow-wrap: anywhere; }
.steps li.done { border-color: color-mix(in srgb, var(--good) 40%, var(--line)); }
.steps li.done .step-name::before { content: "✓"; color: var(--good); }
.steps li.current { border-color: var(--info); background: var(--info-bg); }
.steps li.waiting { border-color: var(--warn); background: var(--warn-bg); }
.steps li.failed { border-color: var(--bad); background: var(--bad-bg); }
.steps li.todo { opacity: .65; }
.chips { display: flex; flex-wrap: wrap; gap: .35rem; margin: .5rem 0 0; padding: 0; list-style: none; }
.chips li { display: inline-flex; align-items: center; gap: .35rem; font-size: .78rem; padding: .15rem .55rem; border-radius: 999px; border: 1px solid var(--line); background: var(--surface); }
.chips li.done::before { content: "✓"; color: var(--good); }
.chips li.pending { color: var(--info); border-color: var(--info); }
.chips li.missed { color: var(--warn); border-color: var(--warn); }

/* Outcome */
.outcome { border-left: 5px solid var(--line); }
.outcome.tone-good { border-left-color: var(--good); } .outcome.tone-warn { border-left-color: var(--warn); }
.outcome.tone-bad { border-left-color: var(--bad); } .outcome.tone-info { border-left-color: var(--info); } .outcome.tone-neutral { border-left-color: var(--muted); }
.outcome-head { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem .75rem; margin-bottom: .5rem; }
.outcome-head h2 { margin: 0; font-size: 1.2rem; }
.outcome .headline { font-size: 1rem; margin: .25rem 0 .75rem; }
.facts { display: flex; flex-wrap: wrap; gap: .5rem 1.5rem; margin: .75rem 0; padding: 0; list-style: none; font-size: .85rem; }
.facts li strong { display: block; font-size: 1.05rem; }
.facts li span { color: var(--muted); }
ol.next { margin: .25rem 0 0; padding-left: 1.4rem; display: grid; gap: .5rem; }
ol.next li { padding-left: .25rem; }
ol.next li .why { color: var(--muted); font-size: .85rem; overflow-wrap: anywhere; }
ol.next li .why ul.reasons { margin: .15rem 0 .2rem; padding-left: 1.1rem; }
.links { display: inline-flex; flex-wrap: wrap; gap: .25rem .75rem; }
a.ext { white-space: nowrap; }
a.ext.inline { white-space: normal; overflow-wrap: anywhere; }
.ext-mark { font-size: .75em; margin-left: .15em; text-decoration: none; display: inline-block; }
.btn { display: inline-flex; align-items: center; gap: .4rem; padding: .45rem .85rem; border-radius: 8px; border: 1px solid var(--line); background: var(--surface); color: var(--fg); text-decoration: none; font-weight: 550; font-size: .875rem; cursor: pointer; white-space: nowrap; }
.btn:hover { background: var(--surface-2); }
.btn.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-fg); }
.btn.primary:hover { filter: brightness(1.05); background: var(--accent); }
.btn[aria-disabled="true"] { opacity: .5; pointer-events: none; }
.btn.danger { color: var(--bad); border-color: var(--bad); }
.btn.danger:hover { background: var(--bad-bg); }
.actions { display: flex; flex-wrap: wrap; gap: .5rem; }

/* Tables */
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); box-shadow: var(--shadow); margin: 0 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: .875rem; }
th, td { text-align: left; padding: .55rem .75rem; border-bottom: 1px solid var(--line); vertical-align: top; }
tbody tr:last-child td { border-bottom: 0; }
th { color: var(--muted); font-weight: 600; font-size: .78rem; text-transform: uppercase; letter-spacing: .03em; background: var(--surface-2); white-space: nowrap; }
tbody tr:hover { background: color-mix(in srgb, var(--surface-2) 60%, transparent); }
td.num { font-variant-numeric: tabular-nums; }
.claim-text { min-width: 16rem; }

/* Definition lists */
dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: .45rem 1.25rem; margin: 0; }
dl.meta dt { color: var(--muted); font-size: .85rem; }
dl.meta dd { margin: 0; overflow-wrap: anywhere; }

/* Collapsible content */
details.fold { border: 1px solid var(--line); border-radius: 8px; background: var(--surface); margin: .5rem 0; }
details.fold > summary { cursor: pointer; padding: .5rem .75rem; font-weight: 600; font-size: .875rem; display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; list-style: none; }
details.fold > summary::-webkit-details-marker { display: none; }
details.fold > summary::before { content: "▸"; color: var(--muted); transition: transform .15s; }
details.fold[open] > summary::before { transform: rotate(90deg); }
details.fold.card { padding: 0; }
details.fold.card > dl, details.fold.card > .table-wrap { margin: 0 1rem 1rem; }
.evidence-table tr:has(+ tr.detail) td { border-bottom: 0; padding-bottom: .2rem; }
.evidence-table tr.detail td { padding-top: 0; }
.evidence-table tr.detail details.fold { margin: 0; }
details.fold > summary .hint { font-weight: 400; color: var(--muted); font-size: .8rem; }
details.fold > :not(summary) { margin: 0 .75rem .75rem; }
pre { background: var(--code); border: 1px solid var(--line); border-radius: 8px; padding: .75rem; overflow: auto; white-space: pre-wrap; word-break: break-word; max-height: 70vh; margin: 0; }
pre.short { max-height: 18rem; }
.diff .add { color: var(--good); } .diff .del { color: var(--bad); }

/* Forms */
label { display: grid; gap: .3rem; font-size: .85rem; font-weight: 550; }
input, select, textarea, button { font: inherit; color: inherit; }
input, select, textarea { padding: .5rem .65rem; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); min-width: 0; width: 100%; }
textarea { resize: vertical; }
button { cursor: pointer; padding: .5rem .9rem; border-radius: 8px; border: 1px solid var(--line); background: var(--surface); font-weight: 550; }
button[type="submit"]:not([value="reject"]):not(.danger) { background: var(--accent); border-color: var(--accent); color: var(--accent-fg); }
button.danger { background: var(--bad); border-color: var(--bad); color: #fff; }
button.danger:hover { filter: brightness(1.08); }
form.delete input[name="confirm"] { width: 16ch; justify-self: start; font-family: var(--mono); }
button:disabled { opacity: .5; cursor: not-allowed; }
form.stack { display: grid; gap: .9rem; max-width: 42rem; }
form.search { display: flex; flex-wrap: wrap; gap: .5rem; align-items: end; max-width: 42rem; margin: 0 0 1rem; }
form.search label { flex: 1 1 16rem; }
fieldset.pick { border: 1px solid var(--line); border-radius: 8px; padding: .4rem .5rem .5rem; margin: 0; display: grid; gap: .15rem; min-width: 0; }
fieldset.pick legend { font-size: .85rem; font-weight: 550; padding: 0 .3rem; }
label.choice { grid-template-columns: auto 1fr; gap: .6rem; align-items: start; font-weight: 400; padding: .45rem .5rem; border-radius: 8px; }
label.choice:hover { background: var(--surface-2); }
label.choice input { width: auto; margin: .2rem 0 0; }
label.choice.disabled { opacity: .6; }
.choice-body { display: grid; gap: .2rem; min-width: 0; }
.choice-title { font-weight: 600; overflow-wrap: anywhere; }

/* New Zero Wire case: numbered steps; on wide screens the briefings on the left, zones and submit beside them. */
.lede { max-width: 52rem; }
.new-case { display: grid; gap: 1rem; align-items: start; }
.step { display: grid; gap: .85rem; margin: 0; min-width: 0; }
.step > * { margin: 0; }
.step form.search { margin: 0; max-width: none; }
.step-head { display: flex; align-items: center; gap: .6rem; }
.step-head h2 { margin: 0; font-size: 1.05rem; }
.step-num { display: inline-grid; place-items: center; width: 1.6rem; height: 1.6rem; border-radius: 50%; background: var(--accent); color: var(--accent-fg); font-weight: 700; font-size: .85rem; flex: none; }
.step-note { font-size: .85rem; margin-top: -.35rem; }
.step .list-meta { margin: 0; }
fieldset.briefings { border: 0; padding: 0; margin: 0; min-width: 0; display: grid; gap: .5rem; }
label.briefing { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: .75rem; align-items: start; padding: .75rem .9rem; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); font-size: .875rem; font-weight: 400; cursor: pointer; transition: border-color .15s, background-color .15s; }
label.briefing:hover { border-color: color-mix(in srgb, var(--accent) 50%, var(--line)); }
label.briefing:has(input:checked) { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: color-mix(in srgb, var(--accent) 7%, var(--surface)); }
label.briefing:has(input:focus-visible) { outline: 2px solid var(--link); outline-offset: 2px; }
label.briefing.disabled { opacity: .6; cursor: not-allowed; }
label.briefing input { width: auto; margin: .2rem 0 0; accent-color: var(--accent); }
.briefing-body { display: grid; gap: .4rem; min-width: 0; }
.briefing-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: .15rem .75rem; }
.briefing-title { font-weight: 650; font-size: .95rem; line-height: 1.35; overflow-wrap: anywhere; }
.briefing-date { color: var(--muted); font-size: .78rem; white-space: nowrap; }
.briefing-summary { color: var(--muted); display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; line-clamp: 2; overflow: hidden; }
.briefing-tags { display: flex; flex-wrap: wrap; gap: .35rem .5rem; align-items: center; }
.briefing-note { color: var(--muted); font-size: .8rem; }
.cve-list { display: inline-flex; flex-wrap: wrap; gap: .3rem; align-items: center; }
.cve-list code { padding: .05rem .4rem; border-radius: 6px; border: 1px solid var(--line); background: var(--code); font-size: .75rem; white-space: nowrap; }
.cve-list code.case-cve { border-color: var(--accent); }
@media (min-width: 1100px) {
	.new-case { grid-template-columns: minmax(0, 1fr) minmax(19rem, 25rem); }
	.step-side { position: sticky; top: 5rem; }
}
form.decide { display: flex; flex-wrap: wrap; gap: .5rem; align-items: end; margin-top: 1rem; }
form.decide label { flex: 1 1 16rem; }
form.filters { display: grid; gap: .75rem; grid-template-columns: minmax(14rem, 2.2fr) repeat(4, minmax(9rem, 1fr)) auto; align-items: end; }
form.filters .filter-actions { display: flex; gap: .5rem; align-items: center; }
form.filters .filter-actions select { width: auto; }
.quick { display: flex; flex-wrap: wrap; gap: .4rem; margin: .75rem 0 0; }
.quick a { font-size: .8rem; padding: .2rem .7rem; border-radius: 999px; border: 1px solid var(--line); text-decoration: none; color: var(--fg); background: var(--surface); }
.quick a[aria-current="true"] { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); font-weight: 600; }

/* Cases list */
.list-meta { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .5rem 1rem; margin: 1rem 0 .5rem; font-size: .85rem; color: var(--muted); }
.cases-table td .sub { display: block; color: var(--muted); font-size: .78rem; }
.cases-table th, .cases-table td { padding-left: .6rem; padding-right: .6rem; }
.cases-table code, .cases-table .nowrap { white-space: nowrap; }
.cases-table .opener { max-width: 14rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cases-table td:first-child .sub { max-width: 16rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pager { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .5rem; }
.empty { text-align: center; padding: 2.5rem 1rem; color: var(--muted); }

/* Proposal */
.proposal { border: 1px solid var(--line); border-radius: var(--radius); padding: 1rem 1.25rem; margin: 1rem 0; background: var(--surface); box-shadow: var(--shadow); }

/* Glossary */
.toc { display: flex; flex-wrap: wrap; gap: .4rem; margin: 0 0 1rem; padding: 0; list-style: none; }
.toc a { font-size: .8rem; padding: .2rem .7rem; border-radius: 999px; border: 1px solid var(--line); text-decoration: none; color: var(--fg); background: var(--surface); }
dl.glossary { display: grid; grid-template-columns: minmax(10rem, 16rem) 1fr; margin: 0; }
dl.glossary dt, dl.glossary dd { padding: .6rem 0; border-bottom: 1px solid var(--line); margin: 0; }
dl.glossary dt { font-weight: 600; padding-right: 1rem; scroll-margin-top: 5rem; overflow-wrap: anywhere; }
dl.glossary dd p { margin: 0 0 .25rem; }
dl.glossary dt:target, dl.glossary dt:target + dd { background: var(--warn-bg); }

/* Tablet */
@media (max-width: 1024px) {
	form.filters { grid-template-columns: repeat(3, minmax(0, 1fr)); }
	form.filters .search { grid-column: 1 / -1; }
	form.filters .filter-actions { grid-column: 1 / -1; }
	.who { max-width: 14rem; }
}
/* Phone */
@media (max-width: 720px) {
	body { font-size: .9375rem; }
	.nav-inline, .who { display: none; }
	.nav-menu { display: block; }
	.menu-label { font-size: .85rem; }
	main { padding-top: 1rem; }
	.card, .proposal { padding: .9rem 1rem; }
	form.filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	dl.meta { grid-template-columns: 1fr; gap: .1rem; }
	dl.meta dd { margin-bottom: .55rem; }
	dl.glossary { grid-template-columns: 1fr; }
	dl.glossary dt { border-bottom: 0; padding-bottom: 0; }
	.steps { grid-template-columns: 1fr; }
	/* Responsive tables: each row becomes a card, each cell shows its column name. */
	.stack-table thead { display: none; }
	.stack-table, .stack-table tbody, .stack-table tr, .stack-table td { display: block; width: 100%; }
	.stack-table tr { border-bottom: 1px solid var(--line); padding: .6rem .75rem; }
	.stack-table tbody tr:last-child { border-bottom: 0; }
	.stack-table td { border: 0; padding: .15rem 0; display: grid; grid-template-columns: 7.5rem 1fr; gap: .5rem; }
	.stack-table td::before { content: attr(data-label); color: var(--muted); font-size: .75rem; text-transform: uppercase; letter-spacing: .03em; padding-top: .1rem; }
	.stack-table td.full { grid-template-columns: 1fr; }
	.stack-table td.full::before { display: none; }
	.claim-text { min-width: 0; }
	.cases-table .opener, .cases-table td:first-child .sub { max-width: none; }
}
@media (max-width: 420px) {
	form.filters { grid-template-columns: 1fr; }
	.brand span { font-size: .95rem; }
}
/* Large desktop and 4K: more room and larger type, still a readable line length. */
@media (min-width: 1600px) { :root { --maxw: 96rem; } }
@media (min-width: 2200px) { html { font-size: 112.5%; } :root { --maxw: 110rem; } }
@media (min-width: 3000px) { html { font-size: 137.5%; } :root { --maxw: 120rem; } }
@media print {
	header.top, .nav-menu, .foot, form.filters, .quick, .pager, form.decide, form.delete, .btn.danger { display: none !important; }
	body { background: #fff; color: #000; }
	details.fold > :not(summary) { display: block; }
	.card, .table-wrap { box-shadow: none; }
}
`;

/**
 * A hash of the stylesheet. Pages ask for /style.css?v=<hash>, so a deploy that changes the
 * styles changes the URL and browsers never pair new pages with a cached old stylesheet.
 */
export const STYLE_VERSION = fnv1a(STYLESHEET);

function fnv1a(text: string): string {
	let hash = 0x811c9dc5;
	for (let i = 0; i < text.length; i++) {
		hash ^= text.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193);
	}
	return (hash >>> 0).toString(16).padStart(8, "0");
}
