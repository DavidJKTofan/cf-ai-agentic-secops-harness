-- The retention purge (retention.ts) reads closed cases oldest first by when they closed.
CREATE INDEX cases_closed ON cases (closed_at) WHERE status = 'closed';
