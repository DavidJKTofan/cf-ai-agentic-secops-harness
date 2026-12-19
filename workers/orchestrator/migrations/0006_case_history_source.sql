-- Evidence from the harness's own closed cases (source 'case_history', item
-- ev-case-history). SQLite cannot change a CHECK constraint in place, so the table is
-- rebuilt with the new list and the same rows. Nothing references evidence_items.
CREATE TABLE evidence_items_new (
  case_id TEXT NOT NULL REFERENCES cases(id),
  package_version INTEGER NOT NULL,
  id TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('security_analytics', 'traffic_analytics', 'rulesets_api', 'intel', 'threat_events', 'zero_wire', 'case_history')),
  request TEXT NOT NULL,
  source_version TEXT,
  collected_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('match', 'no_match', 'absence_supported', 'not_checked')),
  reason TEXT,
  summary_json TEXT NOT NULL,
  r2_key TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  PRIMARY KEY (case_id, package_version, id)
);

INSERT INTO evidence_items_new (case_id, package_version, id, source, request, source_version, collected_at, status, reason, summary_json, r2_key, sha256)
SELECT case_id, package_version, id, source, request, source_version, collected_at, status, reason, summary_json, r2_key, sha256 FROM evidence_items;

DROP TABLE evidence_items;

ALTER TABLE evidence_items_new RENAME TO evidence_items;
