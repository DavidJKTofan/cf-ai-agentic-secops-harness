# Lessons

Short notes from past cases, written and reviewed by people. Every specialist sees this
file as context, labeled as untrusted data. Keep each lesson to one or two lines, say what
evidence showed it, and remove lessons that stop being true. Changes go through code
review like any other prompt change.

- A spike of 404s from one JA4 fingerprint across many paths is usually scanning. It is
  not proof of an exploit attempt unless the paths match a known vulnerable route.
- Monitoring services and uptime checkers often have low bot scores but are verified bots.
  Check `verifiedBots` in ev-client-bots before treating them as automation to block.
- Matches of a managed rule on a single API path with a JSON body are a common false
  positive. Look at the rule ID and path together before calling it an attack.
- Zero matches in a window that has not finished yet says nothing. Only a complete window
  supports absence.
- Several client IPs from one ASN with the same JA4 is one client, not many.
- A rule ID missing from a top-N list of rule IDs says nothing about whether it matched.
  Only a count for that rule ID (ev-zero-wire-rule-matches, ev-impact) does.
- A managed ruleset deployed with a ruleset-wide Log override logs every rule in it,
  including rules Cloudflare adds later, even those that ship with Block.
- Events with action `skip` come from the zone's own rules letting traffic through, and are
  the team's allowlist. Case 0cadc68e: 17,181 skipped events on one host, path and JA4 were
  called scanning and given a T1. Validation now drops T1/T2 on mostly skipped traffic.
