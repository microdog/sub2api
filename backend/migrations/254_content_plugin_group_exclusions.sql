-- 仅为管理员显式停用内容处理的分组保存例外。
CREATE TABLE IF NOT EXISTS sub2api_plugin_group_exclusions (
    plugin_id BIGINT NOT NULL REFERENCES sub2api_plugin_installations(id) ON DELETE CASCADE,
    group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (plugin_id, group_id)
);

CREATE INDEX IF NOT EXISTS idx_sub2api_plugin_group_exclusions_group_id
    ON sub2api_plugin_group_exclusions(group_id);
