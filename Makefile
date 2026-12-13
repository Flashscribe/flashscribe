# Convenience targets; the scripts they call document their settings.
.PHONY: bench

# The reproducible benchmark (scripts/bench/run.sh): BENCH_SECS,
# BENCH_CONCURRENCY, BENCH_DIR, BENCH_TARGETS...
bench:
	scripts/bench/run.sh
