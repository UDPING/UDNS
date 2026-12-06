# DNS and Layer 4 performance

Baseline: upstream commit `a478554`. Measurements compare that checkout with the optimized workspace on the same Apple M4 Pro using Go 1.27.4. These are DNS and control-plane results, not network transit or game-engine measurements.

| Workload | Baseline | Optimized | Change |
|---|---:|---:|---:|
| Warm cache, one Go worker | 233.8 ns/lookup | 145.4 ns/lookup | 37.8% less time |
| Warm cache, eight Go workers | 246.3 ns/lookup | 171.1 ns/lookup | 30.5% less time |
| Warm cache memory | 304 B, 7 allocs/lookup | 256 B, 5 allocs/lookup | 15.8% fewer bytes, 28.6% fewer allocations |
| Four cold UDP lookups, primary silently drops packets | 6.005 s/burst | 2.002 s/burst | 66.7% less time in this outage scenario |
| Attempts sent to the silent resolver | 3/burst | 1/burst | 2 fewer timeouts per burst |
| 20 Layer 4 config refreshes plus 20 DNS answer reorderings | 40 firewall writes | 0 firewall writes | 40 fewer writes after setup |

Warm timings are medians of five runs per worker count; cold timings are medians of three runs with fresh resolvers. The Layer 4 test counts requested firewall transactions using a stand-in for `nft`, not kernel execution time. Including initial setup, that workload went from 42 transactions to 2.

## What changed

- **Resolver:** typed cache keys, bounded eviction and TTL handling, merged simultaneous cache misses, and retained warm caches across unrelated settings changes.
- **Upstream outage handling:** avoid immediately retrying a resolver that failed to answer. Cooldown starts at one second, grows with consecutive failures, and does not treat a domain-specific `SERVFAIL` as a transport failure. The first UDP timeout still takes about two seconds in the benchmark.
- **Layer 4:** leave unchanged firewall tables and accounting state intact; preserve the selected IPv4 destination while DNS still offers it; replace it when it disappears. Configuration changes and client revocations still apply. The forwarding chain checks the connection mark once before any throttling or accounting rules.

## Reproduce

```sh
go test ./internal/resolver -run '^$' -bench '^BenchmarkWarmExchange$' -benchmem -cpu 1,8 -count 5 -benchtime 350ms
go test ./internal/resolver -run '^$' -bench '^BenchmarkColdBurstWithSilentPrimary$' -cpu 1 -count 3 -benchtime 1x
go test ./internal/engine -run '^TestL4(PreservesRulesAndDestinations|AccountingHasOneMarkGuard)$' -v
```

For the baseline DNS timings, run the same benchmarks against the resolver from `a478554`, copying only the two benchmark functions and their `serveUDP`, `ask`, and `answer` helpers into the baseline package.

## Validate on the gaming route

The benchmarks do not measure PUBG match ping, jitter, or packet loss. On a Linux node, verify TCP and UDP forwarding with the generated firewall rules. For the game comparison, collect in-match measurements with direct routing and with the relay, using the same region and mode over several matches. Compare median and high-percentile ping, jitter, and packet loss; keep the relay only if your actual route improves or direct connectivity requires it.
