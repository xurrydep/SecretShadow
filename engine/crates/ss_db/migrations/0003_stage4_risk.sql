-- Stage 4: extend the documented baseline `risk_assessments` and `correlations`
-- tables with Stage 4 explainability fields. No file contents are stored;
-- factors/findings JSON carries bounded evidence only.

ALTER TABLE risk_assessments ADD COLUMN analysis_id INTEGER REFERENCES file_analysis(analysis_id) ON DELETE SET NULL;
ALTER TABLE risk_assessments ADD COLUMN factors_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE risk_assessments ADD COLUMN rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE risk_assessments ADD COLUMN case_bonus INTEGER NOT NULL DEFAULT 0 CHECK (case_bonus BETWEEN 0 AND 35);

ALTER TABLE correlations ADD COLUMN case_key TEXT;
ALTER TABLE correlations ADD COLUMN canonical_path TEXT;
ALTER TABLE correlations ADD COLUMN file_name TEXT;
ALTER TABLE correlations ADD COLUMN event_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE correlations ADD COLUMN analysis_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE correlations ADD COLUMN risk_bonus INTEGER NOT NULL DEFAULT 0;
ALTER TABLE correlations ADD COLUMN rule_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE correlations ADD COLUMN findings_json TEXT NOT NULL DEFAULT '[]';

CREATE UNIQUE INDEX IF NOT EXISTS idx_correlations_case_key ON correlations(case_key);
CREATE INDEX IF NOT EXISTS idx_correlations_score ON correlations(score DESC);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_analysis ON risk_assessments(analysis_id);
