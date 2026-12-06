-- Cases, evidence index, analyses, proposals, approvals and audit events.
-- Raw evidence lives in R2; D1 holds the index and the compact, redacted summaries.

CREATE TABLE cases (
  id TEXT PRIMARY KEY,
  zone_id TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('alert', 'zero_wire', 'schedule', 'threat_events', 'expiry')),
  ref TEXT NOT NULL,                       -- alert ID, CVE ID, schedule name or expire:<proposalId>
  opened_by TEXT NOT NULL,                 -- 'system' or the analyst's Access identity
  status TEXT NOT NULL CHECK (status IN ('open', 'collecting', 'analyzing', 'awaiting_approval', 'logging', 'awaiting_next_stage', 'blocking', 'closed')),
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('report_only', 'insufficient_evidence', 'no_action', 'proposal_invalid', 'not_approved', 'logging_only', 'block', 'rollback', 'deploy_failed', 'error')),
  outcome_reason TEXT,
  window_start TEXT NOT NULL,
  window_end TEXT NOT NULL,
  input_json TEXT NOT NULL,                -- zeroWire, alert, expiryOf as received (untrusted)
  finding_json TEXT,
  workflow_instance_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE UNIQUE INDEX one_open_case ON cases (zone_id, trigger, ref) WHERE status != 'closed';
CREATE INDEX cases_created ON cases (created_at);

CREATE TABLE evidence_items (
  case_id TEXT NOT NULL REFERENCES cases(id),
  package_version INTEGER NOT NULL,
  id TEXT NOT NULL,                        -- short and deterministic, e.g. ev-security-events
  source TEXT NOT NULL CHECK (source IN ('security_analytics', 'traffic_analytics', 'rulesets_api', 'intel', 'threat_events', 'zero_wire')),
  request TEXT NOT NULL,                   -- exact query or endpoint, for replay
  source_version TEXT,
  collected_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('match', 'no_match', 'absence_supported', 'not_checked')),
  reason TEXT,                             -- why not_checked
  summary_json TEXT NOT NULL,              -- compact, redacted facts: the only part a model reads
  r2_key TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  PRIMARY KEY (case_id, package_version, id)
);

CREATE TABLE evidence_packages (
  case_id TEXT NOT NULL REFERENCES cases(id),
  package_version INTEGER NOT NULL,
  manifest_key TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  item_count INTEGER NOT NULL,
  sealed_at TEXT NOT NULL,
  PRIMARY KEY (case_id, package_version)
);

CREATE TABLE analyses (
  case_id TEXT NOT NULL REFERENCES cases(id),
  package_version INTEGER NOT NULL,
  specialist TEXT NOT NULL,
  prompt_version TEXT NOT NULL,
  model TEXT NOT NULL,
  output_r2_key TEXT,                      -- raw model output, kept for replay
  result_json TEXT NOT NULL,               -- validated claims, dropped claims and why
  created_at TEXT NOT NULL,
  PRIMARY KEY (case_id, package_version, specialist)
);

CREATE TABLE proposals (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  zone_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  ruleset_id TEXT NOT NULL,
  rule_id TEXT,                            -- set for PATCH, NULL for a new rule
  stage TEXT NOT NULL CHECK (stage IN ('log', 'block', 'rollback')),
  operation TEXT NOT NULL CHECK (operation IN ('create_rule', 'patch_rule')),
  template TEXT NOT NULL,
  parameters_json TEXT NOT NULL,
  body_json TEXT NOT NULL,                 -- the exact request body sent to dry run and apply
  request_sha256 TEXT NOT NULL,            -- what the approver's signature covers
  previous_json TEXT,                      -- the rule as it was, for rollback
  rationale TEXT NOT NULL,
  expected_impact TEXT NOT NULL,
  evidence_ids TEXT NOT NULL,              -- JSON array
  baseline_version TEXT NOT NULL,          -- ruleset version the proposal was built against
  dry_run_ok INTEGER NOT NULL DEFAULT 0,
  dry_run_error TEXT,
  expires_at TEXT,
  applied_version TEXT,
  applied_rule_id TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX proposals_case ON proposals (case_id);
CREATE INDEX proposals_expiry ON proposals (expires_at) WHERE applied_rule_id IS NOT NULL;

CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id),
  proposal_id TEXT NOT NULL REFERENCES proposals(id),
  stage TEXT NOT NULL CHECK (stage IN ('log', 'block', 'rollback')),
  approver TEXT NOT NULL,                  -- from the Access identity, via the gateway
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
  request_sha256 TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  sig TEXT NOT NULL,                       -- HMAC from the gateway; the broker verifies it
  note TEXT,
  decided_at TEXT NOT NULL
);

-- One decision per proposal.
CREATE UNIQUE INDEX one_decision ON approvals (proposal_id);

CREATE TABLE audit_events (
  id TEXT PRIMARY KEY,
  case_id TEXT,
  actor TEXT NOT NULL,                     -- 'harness' or an Access identity
  action TEXT NOT NULL,
  detail_json TEXT,
  at TEXT NOT NULL
);

CREATE INDEX audit_case ON audit_events (case_id, at);
