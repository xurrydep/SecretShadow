-- Stage 3: per-file analysis storage extensions.
-- details_json keeps the full analysis details (route, format summary);
-- status/duration_ms describe the analysis run; max_severity* and
-- finding_count power list ordering and min_severity filtering.

ALTER TABLE file_analysis ADD COLUMN details_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE file_analysis ADD COLUMN status TEXT NOT NULL DEFAULT 'analyzed';
ALTER TABLE file_analysis ADD COLUMN duration_ms INTEGER;
ALTER TABLE file_analysis ADD COLUMN max_severity TEXT NOT NULL DEFAULT 'info';
ALTER TABLE file_analysis ADD COLUMN max_severity_rank INTEGER NOT NULL DEFAULT 0;
ALTER TABLE file_analysis ADD COLUMN finding_count INTEGER NOT NULL DEFAULT 0;

CREATE INDEX idx_file_analysis_time ON file_analysis (analyzed_at DESC, analysis_id DESC);
CREATE INDEX idx_file_analysis_severity ON file_analysis (max_severity_rank, analysis_id DESC);
