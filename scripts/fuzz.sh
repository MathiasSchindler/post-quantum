#!/bin/bash
# Driver for the nolibc coverage-guided fuzzer (tests/fuzz). The binaries take all control
# over stdin, so this script turns commands and the on-disk corpus into that stream.
set -euo pipefail

cd "$(dirname "$0")/.."
build=.build/macos-arm64
state=.build/fuzz
corpus=$state/corpus
crashes=$state/crashes
seed=${FUZZ_SEED:-1}
seconds=${FUZZ_SECONDS:-60}
execs=${FUZZ_EXECS:-0}
exec_timeout=${FUZZ_TIMEOUT:-2}
jobs=${FUZZ_JOBS:-1}
binary=${FUZZ_BINARY:-$build/fuzz-cov}

usage() {
    cat >&2 <<'USAGE'
usage: bash scripts/fuzz.sh COMMAND [ARGS]
  list                     print the fuzz targets
  check                    self-check + short run on fuzz, fuzz-lto and fuzz-cov
  run [TARGET...|all]      coverage-guided campaign; corpus in .build/fuzz/corpus/<target>
  replay FILE...           re-execute framed records (corpus entries or saved crashes)
  merge [TARGET...|all]    minimise the corpus to inputs that add coverage
environment: FUZZ_SEED FUZZ_SECONDS FUZZ_EXECS FUZZ_TIMEOUT (per input, seconds)
             FUZZ_JOBS (parallel run processes) FUZZ_BINARY (default .build/macos-arm64/fuzz-cov)
USAGE
    exit 2
}

for value in "$seed" "$execs"; do [[ $value =~ ^[0-9]+$ ]] || usage; done
for value in "$seconds" "$exec_timeout" "$jobs"; do [[ $value =~ ^[1-9][0-9]*$ ]] || usage; done
[[ $# -ge 1 ]] || usage
command=$1; shift
[[ -x $binary ]] || { printf 'FAIL: %s missing; build with bash scripts/macos-smoke.sh fuzz\n' "$binary" >&2; exit 2; }

targets=()
while IFS= read -r name; do targets+=("$name"); done < <(printf 'mode list\ninputs\n' | timeout -k 2 10 "$binary")

select_targets() {
    selected=()
    if [[ $# -eq 0 || $1 == all ]]; then selected=("${targets[@]}"); return; fi
    for name in "$@"; do
        [[ " ${targets[*]} " == *" $name "* ]] || { printf 'FAIL: unknown target %s\n' "$name" >&2; exit 2; }
        selected+=("$name")
    done
}

# Corpus files are already framed ("name len\n" + bytes), so concatenation is the input stream.
emit_corpus() {
    for name in "$@"; do
        find "$corpus/$name" -type f -exec stat -f '%z %N' {} + 2>/dev/null
    done | sort -n | cut -d' ' -f2- | tr '\n' '\0' | xargs -0 -r cat --
}

control() { # mode, extra control lines...
    printf 'mode %s\nseed %s\nseconds %s\nexecs %s\ntimeout %s\n' "$1" "$seed" "$seconds" "$execs" "$exec_timeout"
    shift
    for line in "$@"; do printf '%s\n' "$line"; done
    for name in "${selected[@]}"; do printf 'target %s\n' "$name"; done
    printf 'inputs\n'
}

save_crash() { # status, crash record, log
    local status=$1 record=$2 log=$3 kind=failure
    [[ $status == 142 ]] && kind=timeout
    tail -n 5 "$log" >&2
    if [[ -s $record ]] && [[ $(head -c 1 "$record" | od -An -tu1 | tr -d ' ') != 0 ]]; then
        local name sum
        name=$(head -n 1 "$record" | cut -d' ' -f1)
        sum=$(shasum -a 256 "$record" | cut -c1-16)
        mkdir -p "$crashes"
        cp "$record" "$crashes/$name-$kind-$sum"
        printf 'FAIL: %s (exit %s) in target %s\n  saved: %s\n  replay: bash scripts/fuzz.sh replay %s\n' \
            "$kind" "$status" "$name" "$crashes/$name-$kind-$sum" "$crashes/$name-$kind-$sum" >&2
    else
        printf 'FAIL: exit %s before any input executed\n' "$status" >&2
    fi
}

campaign() { # binary, log
    local bin=$1 log=$2 record=$state/current-$$-$RANDOM status=0
    : > "$log"
    { control run "out $corpus" "crash $PWD/$record"; emit_corpus "${selected[@]}"; } |
        timeout -k 5 $((seconds + 120)) "$bin" >"$log" 2>&1 || status=$?
    if [[ $status != 0 ]]; then save_crash "$status" "$record" "$log"; rm -f "$record"; return "$status"; fi
    rm -f "$record"
    tail -n 1 "$log"
}

mkdir -p "$state"
for name in "${targets[@]}"; do mkdir -p "$corpus/$name"; done

case $command in
    list) printf '%s\n' "${targets[@]}";;
    run)
        select_targets "$@"
        pids=(); base=$seed
        for ((job = 0; job < jobs; ++job)); do
            seed=$((base + job))
            printf 'Running %s targets=%s seed=%s seconds=%s (log: %s)\n' "$binary" "${selected[*]}" "$seed" "$seconds" "$state/job-$job.log"
            campaign "$binary" "$state/job-$job.log" & pids+=($!)
        done
        failed=0
        for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
        exit "$failed";;
    replay)
        [[ $# -ge 1 ]] || usage
        selected=()
        { printf 'mode replay\ntimeout %s\ninputs\n' "$exec_timeout"; cat -- "$@"; } |
            timeout -k 2 120 "$binary";;
    merge)
        select_targets "$@"
        fresh=$state/merge-$$
        rm -rf "$fresh"
        mkdir -p "$fresh"
        for name in "${selected[@]}"; do mkdir -p "$fresh/$name"; done
        { control merge "out $fresh"; emit_corpus "${selected[@]}"; } | timeout -k 5 3600 "$binary"
        for name in "${selected[@]}"; do
            before=$(find "$corpus/$name" -type f | wc -l | tr -d ' ')
            after=$(find "$fresh/$name" -type f | wc -l | tr -d ' ')
            rm -rf "${corpus:?}/$name"
            mv "$fresh/$name" "$corpus/$name"
            printf 'MERGED %s: %s -> %s\n' "$name" "$before" "$after"
        done
        rm -rf "$fresh";;
    check)
        select_targets all
        seconds=${FUZZ_SECONDS:-5}
        for variant in fuzz fuzz-lto fuzz-cov; do
            [[ -x $build/$variant ]] || { printf 'FAIL: %s missing\n' "$build/$variant" >&2; exit 2; }
            printf 'Checking %s (%ss)\n' "$variant" "$seconds"
            # The gate must not depend on, or grow, the local corpus.
            corpus_saved=$corpus; corpus=$state/check-$$
            for name in "${targets[@]}"; do mkdir -p "$corpus/$name"; done
            status=0
            campaign "$build/$variant" "$state/$variant-check.log" || status=$?
            rm -rf "$corpus"; corpus=$corpus_saved
            [[ $status == 0 ]] || exit "$status"
        done;;
    *) usage;;
esac
