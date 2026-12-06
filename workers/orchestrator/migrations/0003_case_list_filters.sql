-- Indexes for the case list's filters (cases.ts, listCases). Each keeps the newest-first
-- keyset order, so a filtered page reads only the rows it shows.
CREATE INDEX cases_status_created ON cases (status, created_at, id);
CREATE INDEX cases_zone_created ON cases (zone_id, created_at, id);
CREATE INDEX cases_trigger_created ON cases (trigger, created_at, id);
