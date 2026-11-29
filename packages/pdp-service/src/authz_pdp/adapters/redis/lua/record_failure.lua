-- LOGIN_FAILURE, MFA_FAILURE. KEYS: marker, failed. ARGV: marker_ttl, event_id, at_ms, cutoff_ms, ttl
redis.call('ZADD', KEYS[2], ARGV[3], ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', '(' .. ARGV[4])
redis.call('EXPIRE', KEYS[2], ARGV[5])
return 1
