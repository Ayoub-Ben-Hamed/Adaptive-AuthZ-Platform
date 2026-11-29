-- LOGOUT. KEYS: marker, session. ARGV: marker_ttl, event_id, at_ms, user, session_ttl
ensure_session(KEYS[2], ARGV[4], ARGV[5])
redis.call('HSET', KEYS[2], 'active', '0')
return 1
