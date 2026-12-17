-- Removed peers. A peer that orders still refer to stays as a disabled row
-- with a revoked token and a renamed name, so its name can be used again.
ALTER TABLE peers ADD COLUMN removed_at TEXT NOT NULL DEFAULT '';
