-- SENSITIVE_ACTION. KEYS: marker, session, sensitive.
-- ARGV: marker_ttl, event_id, at_ms, user, cutoff_ms, session_ttl, sensitive_ttl
ensure_session(KEYS[2], ARGV[4], ARGV[6])
redis.call('ZADD', KEYS[3], ARGV[3], ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', '(' .. ARGV[5])
redis.call('EXPIRE', KEYS[3], ARGV[7])
return 1
