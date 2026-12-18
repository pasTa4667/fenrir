# M4 per-client rate limit (dns-server)

Implements SPEC §1.2's existing default, not a new ACL/security default:
1000 admitted well-formed queries per 60 seconds per socket-source IP. UDP/TCP and
all listeners of a Server share buckets. Apply after protocol/ACL admission and before
the handler; refused requests never reach query-log. Return REFUSED, not drop; keep a
rate-limited TCP connection open (unlike ACL refusal).

Per-client fixed windows use monotonic time, beginning at the first request. Count all
queries including refused ones. The first 1000 are permitted. Once limited, a client
remains refused until a complete subsequent window has at most 1000 requests; a whole
idle window qualifies. Expire inactive buckets only after two full intervals so churn
cannot erase a recent limit. Default table cap 4096; saturation refuses unknown clients,
never evicts active buckets. Cleanup is lazy on saturated insertion, no polling timer.

Options: count (0 disables for explicitly unbounded benchmark runs), interval (nonzero),
client capacity 1..1,000,000. Reject invalid configs. Inject Instant in pure state-machine
tests; socket tests share a small count between UDP and TCP and count handler invocations.
