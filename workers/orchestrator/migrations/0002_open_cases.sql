-- Open cases by last update, for the daily check that closes cases whose Workflow ended
-- without closing them (cases.ts, staleOpenCases).
CREATE INDEX open_cases_updated ON cases (updated_at) WHERE status != 'closed';
