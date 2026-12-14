-- Farman operational runtime limits.
-- Remove product hard ceilings from job/task execution time. Device/Group
-- operational policy is authoritative for autonomous L4 execution.
-- jobs timeout_sec=0 means no execution deadline; tasks remain finite but have
-- no product maximum.

ALTER TABLE tasks
    DROP CONSTRAINT IF EXISTS tasks_timeout_valid;
ALTER TABLE tasks
    ADD CONSTRAINT tasks_timeout_valid
    CHECK (timeout_sec >= 5);

ALTER TABLE jobs
    DROP CONSTRAINT IF EXISTS jobs_timeout_valid;
ALTER TABLE jobs
    ADD CONSTRAINT jobs_timeout_valid
    CHECK (timeout_sec = 0 OR timeout_sec >= 5);
