-- 每次请求的遥测字段；全部可空，历史行保持 NULL。
ALTER TABLE usage_logs
    ADD COLUMN IF NOT EXISTS ttfb_ms INTEGER,
    ADD COLUMN IF NOT EXISTS first_text_ms INTEGER,
    ADD COLUMN IF NOT EXISTS first_reasoning_ms INTEGER,
    ADD COLUMN IF NOT EXISTS request_bytes BIGINT,
    ADD COLUMN IF NOT EXISTS response_bytes BIGINT,
    ADD COLUMN IF NOT EXISTS upstream_bytes BIGINT,
    ADD COLUMN IF NOT EXISTS reasoning_tokens INTEGER,
    ADD COLUMN IF NOT EXISTS stop_reason VARCHAR(64);
