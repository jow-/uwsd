# uwsd mutation fuzzer

A dependency-free (pure Python stdlib) mutation fuzzer for uwsd. It feeds
generated and mutated protocol data into a running uwsd instance and watches
for crashes, hangs, and ASan/UBSan reports. No external fuzzing framework is
required, so it runs anywhere CTest runs.

## Quick start

```sh
# fuzz every mode for 1500 iterations each, using the build/ binary
python3 tests/fuzz/fuzz_uwsd.py --bin build/uwsd

# a single mode, deterministic (same --seed + --iterations => same inputs)
python3 tests/fuzz/fuzz_uwsd.py --mode response --seed 16 --iterations 500

# time-bounded instead of iteration-bounded
python3 tests/fuzz/fuzz_uwsd.py --mode ws --seconds 30

# under AddressSanitizer, to catch memory errors the plain build hides
python3 tests/fuzz/fuzz_uwsd.py --mode request --bin asan-build/uwsd --seed 7
```

A short smoke fuzz is wired into CTest as `uwsd_fuzz_smoke`
(`--seed 16 --iterations 120`, label `fuzz`). The longer stress suite is
`uwsd_stress` (label `stress`).

## Modes

Select one (or `all`, the default) with `--mode`:

| mode       | surface fuzzed                                            | backend        |
|------------|-----------------------------------------------------------|----------------|
| `request`  | request parser (`http_request_recv`)                       | serve-file     |
| `response` | response parser (`http_response_recv`, the issue #16 path) | proxy-tcp mock |
| `cgi`      | CGI/script response reconstruction                         | CGI worker     |
| `ws`       | WebSocket frame parser (`ws.c`)                            | upgraded conn  |
| `config`   | config file parsing (must start cleanly or exit non-zero,  | `uwsd -f`      |
|            | never die by signal)                                       |                |

## Command-line options

```
--mode {request,response,cgi,ws,config,all}   which surface to fuzz (default: all)
--seed N                                      RNG seed (default: random)
--iterations N                                stop after N iterations (default: 1500)
--seconds T                                   stop after T seconds (overrides iterations)
--bin PATH                                    uwsd binary (default: $UWSD_BIN or tests default)
--harvest                                     also seed from tests/test_uwsd.py literals
--repro FILE                                  replay a single saved crash input
--verbose, -v                                 per-iteration progress
```

`--iterations` and `--seconds` are mutually exclusive in effect; if neither is
given the default is 1500 iterations per mode.

## Reproducing a crash

Confirmed crashes are saved as `crashes/<mode>-<seed>-<iter>.bin` alongside a
`<mode>-<seed>-<iter>.cmd` file holding the exact command. Replay it with:

```sh
python3 tests/fuzz/fuzz_uwsd.py --repro crashes/response-16-47.bin
```

`--repro` starts a fresh uwsd, sends the single input, health-checks the
server, and exits. It **ignores `--seed` and `--iterations`** — those only
affect the live fuzz loop. Note that some bugs (e.g. the downstream-send spin)
need accumulated state across many iterations and may not reproduce from a
single input; treat saved crashes as detection markers, not always-standalone
reproductions.

## Determinism

The RNG is seeded with `seed + sum(ord(mode))`, so a given `--seed` and
`--iterations` always produce the same input sequence. This makes crashes
reproducible: re-run with the recorded seed to hit the same iteration.

## Layout

```
tests/fuzz/
  fuzz_uwsd.py     the fuzzer
  payload.uc       helper CGI payload script used by the cgi mode
  corpus/          seed inputs (one per file); fuzzed directly and mutated
  crashes/         harvested crash inputs + .cmd repro commands (git-ignored)
```

### Adding corpus seeds

Drop a new file into `corpus/`. Name it after the surface it exercises
(`req_*`, `resp_*`, `ws_*`, …). Seeds are used both as-is and as mutation
parents, so a good seed is a well-formed message with the interesting
structure you want to perturb. Keep them small.

`--harvest` additionally extracts the HTTP message literals embedded in
`tests/test_uwsd.py`, reusing the existing raw-HTTP test suite as extra corpus
without duplicating it by hand.

## Health checks

Every `HEALTH_EVERY` (48) iterations the fuzzer sends a known-good request and
asserts uwsd still answers within `HEALTH_TIMEOUT` (2 s). This catches hangs
and busy-loops that do not crash the process — for example the downstream-send
spin, where uwsd accepted connections but never replied. A failed health check
is reported as a failure even though the server is still alive.

## What the fuzzer has found

Running this suite surfaced several real bugs, each now fixed and covered by a
regression test in `tests/test_uwsd.py`:

- **double free** on a client RST during an incomplete request body
  (`test_reset_during_body`).
- **100% CPU busy-loop** in the proxy downstream-send path when the upstream
  left trailing bytes pending at `STATE_HTTP_BODY_CLOSE`
  (`test_proxy_trailing_bytes_no_spin`).
- broken **HTTP pipelining** and a lost client `Connection: close` intent on
  proxy/CGI paths (see the `pipelined *` tests).

If you add a new feature or parser path, add a corpus seed for it and a
corresponding regression test once a crash is confirmed.