CREATE TABLE agent_pending (
 id TEXT PRIMARY KEY, actor_id TEXT NOT NULL, tool_name TEXT NOT NULL,
 args_json TEXT NOT NULL, args_hash TEXT NOT NULL CHECK(length(args_hash)=64),
 operation_key TEXT NOT NULL, target_id TEXT NOT NULL
);
CREATE TABLE agent_effects (
 operation_key TEXT PRIMARY KEY, target_id TEXT NOT NULL, resolution_code TEXT NOT NULL
);
