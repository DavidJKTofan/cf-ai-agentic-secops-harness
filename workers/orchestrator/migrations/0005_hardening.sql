-- One decision per case for the stage after Log. Block and rollback are separate
-- proposals, so the per-proposal index (one_decision) let two people record conflicting
-- decisions at once; the Workflow acts on only one of them.
CREATE UNIQUE INDEX one_next_decision ON approvals (case_id) WHERE stage IN ('block', 'rollback');

-- Lookups by rule: the expiry check, latestAppliedBody and the retention checks.
CREATE INDEX proposals_zone_applied_rule ON proposals (zone_id, applied_rule_id) WHERE applied_rule_id IS NOT NULL;
CREATE INDEX proposals_zone_rule ON proposals (zone_id, rule_id) WHERE rule_id IS NOT NULL;
CREATE INDEX approvals_case ON approvals (case_id);

-- Set on a Log proposal when an expiry case found nothing to roll back (the rule was
-- deleted or disabled by hand). The daily expiry check then stops asking about it, so
-- such rules cannot take every slot of its batch.
ALTER TABLE proposals ADD COLUMN resolved_at TEXT;
