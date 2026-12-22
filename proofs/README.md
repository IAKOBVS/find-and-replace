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
| Pipeline root FSM (`root_phase_ty`) | `include/stage.h:110-116`, `src/pipeline.c`, `src/process.c:618` | Modeled here (`tla/RootFSM.tla`) |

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
`src/process.c:618-654`), C (main or the grep UI) consumes the EOS, and main
retires the root. `Roots = 2` lets TLC check that a second root only starts
after the first is retired.

Checked (`EarlyRetire = FALSE`):

- `TypeOK`
- `SingleRootInFlight`: at most one root has live workers or is not retired
- `NoRetireBeforeEOS`: a retired root has published EOS
- `RetiredDrained`: a retired root has all B workers finished
- `PhaseOrder`: DRAINING/EOS/DONE only after A published and enumerated the root
- `DoneImpliesEOS`, `EOSUnique`

Run it:

```sh
cd proofs/tla
tlc -config RootFSM.cfg RootFSM.tla
```

Last run (2026-12-22, `Workers = 2`, `Roots = 2`, `MaxJobs = 1`): no error,
817 states generated, 331 distinct, complete graph depth 21.

### Expected violation: early grep retirement

`RootFSM-early-retire.cfg` sets `EarlyRetire = TRUE`, modelling the grep TUI
acknowledging a user selection before EOS (`src/terminal.c:1846-1850`, which
lets `pipeline_run` return at `src/pipeline.c:548-553`). TLC reports:

```
Error: Invariant NoRetireBeforeEOS is violated.
... ProcessJob -> RetireGrepSelect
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
