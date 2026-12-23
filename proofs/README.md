# Proofs - find-and-replace

Verdict: **MODEL-ONLY** (see `projects/LEAN-VERIFICATION-FEASIBILITY.md` §6).
Full functional proof of the C code is not feasible: the interesting behavior
lives in threads, atomics, terminal I/O and jstring's replace/regex engine.
What is feasible is a small model of the pure core plus invariant checking.

## Chosen tool

**TLA+ / TLC** (`tla2tools` 2.19, Java 21) for the concurrent data structures.
No Lean toolchain is installed in the workspace, so Lean models are out of
scope for now; TLA+ is the right tool for the SPSC/SPMC/pipeline protocols.
`process_buffer_compute` and backreference validation are pure enough for a
future Lean or TLA+ value-level model, but are not modeled yet.

## Candidates

| Candidate | Location | Modelable? |
|---|---|---|
| `process_buffer_compute` (fixed + regex replace, trailing-newline invariant) | `src/process.c:246-272` | MODEL-ONLY: pure core, but replacement semantics live in jstring |
| Backreference validation (`\1`..`\9` vs `re_nsub`, `\\` handling) | `src/process.c:845-862` | MODEL-ONLY: small pure scanner, good Lean target |
| SPSC ring buffer (`send`/`try_send`/`recv`/`try_recv`) | `include/spsc.h:198-345` | Modeled here (`tla/SPSC.tla`) |
| SPMC work queue (ticket/sequence publication) | `include/spmc.h:90-231` | Modeled here (`tla/SPMC.tla`) |
| Pipeline root FSM (`root_phase_ty`) | `include/stage.h:110-116`, `src/pipeline.c`, `src/process.c:619` | Modeled here (`tla/RootFSM.tla`) |

## SPSC model

`tla/SPSC.tla` models the bounded ring: monotone `head`/`tail` counters, a
capacity-`Cap` slot array, and FIFO delivery. It abstracts away memory order,
backoff/spin, the `closed` flag and the actual pointer payload; it checks:

- `TypeOK`
- `Bounded`: `head <= tail` and `tail - head <= Cap`
- `FIFO`: `consumed` is exactly the prefix of `produced`
- `SlotContents`: a slot is empty or holds a produced-but-not-consumed item

`MaxItems` bounds how many items are ever produced so TLC terminates in
seconds.

Run it:

```sh
cd proofs/tla
tlc -config SPSC.cfg SPSC.tla
```

Last run (2026-12-22, `Cap = 2`, `MaxItems = 6`): no error, 25 states
generated, 18 distinct, complete graph depth 13.

## SPMC model

`tla/SPMC.tla` models the ticket queue in `include/spmc.h`: one producer
publishing item `tail` into a capacity-`Cap` slot ring, `Consumers`
consumers that reserve a ticket by advancing `head` before the item exists
(blocking `recv`) or claim and complete atomically (`try_recv`), and the
per-slot sequence numbers (free slot `i` of generation `g` has
`seq = g*Cap + i`, a published item `g` has `seq = g + 1`). It abstracts
away memory order, backoff and channel close. It checks:

- `TypeOK`
- `ClaimPrefix` / `ClaimUnique`: completed + pending tickets are exactly
  `0..head-1`, and no two consumers hold the same ticket
- `NoDup`: no item is delivered twice
- `NoLoss`: every completed ticket was produced and is recorded exactly once
- `BoundedTickets`: `head <= tail + Consumers` (each consumer waits on at
  most one ticket)
- `SlotInv`: slot sequence numbers stay in their generation lattice; a
  published slot holds a produced, unconsumed item; a free slot is at most
  `Cap-1` ahead of the producer and its previous generation was consumed
- `TerminalNoLoss`: at quiescence (`tail = MaxItems`, `head = tail`, no
  pending ticket) every item was consumed

Run it:

```sh
cd proofs/tla
tlc -config SPMC.cfg SPMC.tla
```

Last runs (2026-12-22, no error):

| Cap | MaxItems | Consumers | States generated | Distinct | Depth |
|---|---|---|---|---|---|
| 2 | 3 | 2 | 139 | 73 | 10 |
| 3 | 4 | 2 | 359 | 177 | 13 |

Scope notes: completion order is not FIFO across consumers (a consumer that
reserved earlier may finish later); the FIFO property that does hold, and is
checked, is claim order (`ClaimPrefix`). The close path - blocking `recv`
returning `NULL` without recycling its slot - is a documented latent issue
(`docs/STATE_MACHINES.md` §15) and is not modeled.

## Root FSM model

`tla/RootFSM.tla` models `root_ctx_ty` (`include/stage.h:110-116`) through
`pipeline_run`: main initializes a root and submits it, Stage A publishes
`current_root` + epoch and enumerates it (`src/traverse.c`), B workers drain
jobs and the last one stores `ROOT_EOS` (`maybe_send_eos`,
`src/process.c:619-654`), C (main or the grep UI) consumes the EOS, and main
retires the root. `Roots = 2` lets TLC check that a second root only starts
after the first is retired.

The completion step is modeled **non-atomically**, matching the code:
`FinishWorker` is `finish_worker` (`src/process.c:676`) - it only bumps
`workers_done`, records the worker in `finished`, and re-stores `DRAINING` -
while `MaybeSendEOS` is `maybe_send_eos` (`src/process.c:619`), a separate
step enabled once `eos_taken`, `workers_done = Workers` and
`jobs_done = total`. TLC therefore explores the window between a counter
bump and the barrier test that the earlier atomic `FinishWorker` hid. It
abstracts memory ordering (the C loads/stores are acquire/release; the model
is sequentially consistent) and lets `MaybeSendEOS` be scheduled
independently, which over-approximates the real call sites (idle path, EOS
job, after a data job) and is therefore conservative for invariant checking.

Checked (`EarlyRetire = FALSE`):

- `TypeOK`
- `SingleRootInFlight`: at most one root has live workers or is not retired
- `NoRetireBeforeEOS`: a retired root has published EOS
- `RetiredDrained`: a retired root has all B workers finished
- `EOSImpliesDrained`: published EOS implies all B workers finished
- `PhaseOrder`: DRAINING/EOS/DONE only after A published and enumerated the root
- `DoneImpliesEOS`, `EOSUnique`

Run it:

```sh
cd proofs/tla
tlc -config RootFSM.cfg RootFSM.tla
```

Last run (2026-12-23, `Workers = 2`, `Roots = 2`, `MaxJobs = 1`): no error,
901 states generated, 367 distinct, complete graph depth 23. (Before the
split, 2026-12-22: 817 generated, 331 distinct, depth 21.) The extra
interleavings do not break `RetiredDrained`: `workers_done` and `jobs_done`
only grow, so whichever worker runs `maybe_send_eos` last observes both
barriers, and EOS is never published before every worker finished.

### Expected violation: early grep retirement

`RootFSM-early-retire.cfg` sets `EarlyRetire = TRUE`, modelling the grep TUI
acknowledging a user selection before EOS (`src/terminal.c:1846-1850`, which
lets `pipeline_run` return at `src/pipeline.c:548-553`). TLC reports:

```
Error: Invariant NoRetireBeforeEOS is violated.
... ProcessJob -> RetireGrepSelect
```

`RootFSM-early-retire-drained.cfg` checks `RetiredDrained` alone under the
same setting (`EarlyRetire = TRUE`); it is also violated by the same trace
(`StartRoot(grepLive) -> Publish -> Enumerate -> ProcessJob ->
RetireGrepSelect` leaves `retired = TRUE` with `workersDone = 0`):

```
Error: Invariant RetiredDrained is violated.
```

So `pipeline_run` can return - and the stack `root_ctx_ty` be reused by the
next root - while B/D workers are still draining the old root. Grep roots
also never store `ROOT_DONE` (the only store is `src/pipeline.c:592` on the
non-grep path), so the phase enum never reaches its documented terminal
state for them (`DIAGRAM.md:160-165`). This is model-level evidence; the
C-level consequence (cross-root interference) needs a runtime/TSan check.
Suggested fix: drain the root (wait for EOS) before acking the selection, or
have the UI store `ROOT_DONE` on EOS. Related: `docs/STATE_MACHINES.md`
§10, §19.

## CBMC: `process_buffer_compute` (fixed-string path)

Task `2026-12-22-1028/repro-fixes/r33-find-and-replace`. CBMC 6.11.0
(640889b). RAM checked first (`free -m`: ~25 GiB available). Harness:
`proofs/cbmc/process_buffer_harness.c` - it `#include`s the real
`src/process.c`, defines the global `G` (which lives in `main.c`), forces the
fixed-string path (`G.mode = 0`, `G.n = 1`), and calls the real static
`process_buffer_compute` with a 1-byte find/replace and a buffer of at most 4
bytes. Properties: P1 return code is `SUCC` or `ERR`; P2 `size <= capacity`;
P3 the buffer is empty or ends in `'\n'` (the trailing-newline invariant).
Checked with `--bounds-check --pointer-check --signed-overflow-check
--div-by-zero-check`.

The jstring headers are header-only under `JSTR_IMPLEMENTATION` (the tool
normally links `libjstr.so`), so the implementation has to be included for
the engine to have a body. Preprocess and run:

```sh
gcc -E -std=gnu11 -Dalignas=_Alignas -DJSTR_IMPLEMENTATION \
    -I. -Iinclude -I/usr/local/include -pthread \
    proofs/cbmc/process_buffer_harness.c -o /tmp/opencode/pb/harness_impl.i
cbmc /tmp/opencode/pb/harness_impl.i --c11 --unwind 12 \
     --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check
```

Result (2026-12-23):

```
** 1 of 4630 failed (2 iterations)
VERIFICATION FAILED
[jstr_rplcn_len_exec_j.no-body.jstr_rplcn_len_exec] no body for callee jstr_rplcn_len_exec: FAILURE
```

P1, P2 and P3 all pass, and there are no bounds/pointer/overflow failures and
no unwinding-assertion failures at `--unwind 12`. The single failure is not a
property violation: `include/replace.h` declares `jstr_rplcn_len_exec`
before the `JSTR_IMPLEMENTATION` block that defines its body (the definition
lands later in the TU), so the call inside the `jstr_rplcn_len_exec_j` wrapper
binds to the external symbol exported by `libjstr.so`. CBMC cannot see a body
for it.

Without `-DJSTR_IMPLEMENTATION` (the prebuilt declaration-only headers) the
run is `5 of 1188 failed`: both `jstr_pushback` and the engine are opaque, so
they return nondeterministically without updating the buffer and P3 fails
spuriously. The implementation include is therefore required.

Classification: **HARNESS-LIMITED** at the replace-engine boundary. The
wrapper logic of `process_buffer_compute` is verified, but the engine body is
not in the translation unit. Closing it would need either a reordered jstring
include (upstream change) or a checked model of the fixed-string replace
engine; the TLA+/fuzz work covers the pipeline side. The regex path is out of
scope here (it needs a compiled `G.regex`).

## Runtime check: early grep retirement (TSan)

The `RootFSM-early-retire` counterexample above is real in C. Harness
`proofs/tsan/early-retire.sh` drives the grep TUI through the pty driver with
Enter 200 ms after the first match (scan still live) and Ctrl-D at 5 s, under
the TSan build (`build-tsan/find-and-replace`, `FAR_USE_PTHREAD=1`). With
`--grep -r d1` (one root) TSan reports nothing; with `--grep -r d1 d2` (the
second root reuses the same stack `root_ctx_ty` in `process_target_arg`) it
reports **9 data races**, e.g.:

```
SUMMARY: ThreadSanitizer: data race src/main.c:754 in process_target_arg
  Write of size 8 ... #0 process_target_arg src/main.c:754
  Previous read of size 8 ... #0 process_thread src/process.c:759
SUMMARY: ThreadSanitizer: data race src/pipeline.c:538 in pipeline_run
SUMMARY: ThreadSanitizer: data race src/traverse.c:193 in traverse_thread
```

`main.c:754` is `root.a = a` (next root) racing `job->root->a->find`
(`process.c:759`, previous root's worker). The tool still exits 0: the
evidence is the race, not a corrupted result. `pipeline_shutdown` joins the
workers afterwards, so the race window is between the early return at
`pipeline.c:548-553` and the join; the second root is the trigger (matching
`Roots = 2` in the model). Raw log:
`agentic/runs/2026-12-22-1028/repro-fixes/proofs/r33-early-retire-tsan.log`.
Run it with `KEEP=1 ./proofs/tsan/early-retire.sh 1` (RAM gate:
`agentic/check-resources.sh` first).
