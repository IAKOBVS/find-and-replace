# Threading Architecture Diagram Specification

This document is the Mermaid-based specification for the current threading and queue architecture in `find-and-replace`. It describes the implemented persistent pipeline: A traversal, B process worker pool, C UI/result consumer, and D live-grep scan worker.

## Conventions

- A: traversal producer, one thread.
- B: process worker pool, `N` threads; default is online CPU count, overridden by `FAR_THREADS` or `-j N`.
- C: UI/result consumer. In normal modes, main is C. In interactive grep, a dedicated `terminal_ui_thread` is C.
- D: live grep scan/cache worker, one thread, only active while the pipeline is started.
- SPSC: bounded single-producer/single-consumer queue.
- SPMC: bounded single-producer/multi-consumer queue.
- Per-worker queues are indexed by worker `i`: `done_i`, `grep_work_i`, `res_return_i`.
- Arrows show ownership transfer or message direction, not mere function calls.

## Ground truth

| Area | Source |
|---|---|
| Pipeline lifecycle, queues, startup/shutdown | `src/pipeline.c:1014-1140` |
| Queue fields and private state | `src/pipeline.c:22-61` |
| Worker count parsing and default | `src/pipeline.c:106-173` |
| Thread compatibility layer | `include/thread_compat.h:7-23` |
| A traversal thread | `src/traverse.c:111-178` |
| B worker loop and EOS completion | `src/process.c:635-725`, `src/process.c:557-614` |
| C result application | `src/ui.c:621-691` |
| D grep worker | `src/grep_worker.c:678-738` |
| Interactive grep UI thread | `src/terminal.c:2382-2428` |
| Root contract and phases | `include/stage.h:110-170` |
| Test coverage | `tests/pipeline/pipeline.sh`, `tests/pipeline/pipeline_unit.c`, `tests/pipeline/spsc_unit.c`, `tests/pipeline/spmc_unit.c` |

`docs/STATE_MACHINES.md` is useful historical audit material, but some line references in it are stale; the diagrams below use current source as ground truth.

## Thread and queue topology

```mermaid
flowchart LR
  Main["Main thread / orchestrator"] -->|"cmd SPSC"| A["A: traverse_thread"]
  A -->|"work SPMC"| B["B worker pool: process_thread x N"]
  B -->|"done_i SPSC"| C["C: main UI and result consumer"]
  B -->|"grep_work_i SPSC"| D["D: grep_worker_thread"]
  D -->|"grep_msg SPSC"| CUI["C: terminal_ui_thread"]
  CUI -->|"grep_cfg SPSC"| D
  CUI -->|"grep_retire SPSC"| D
  D -->|"grep_msg_return SPSC"| CUI
  D -->|"retire_node_return SPSC"| CUI
  C -->|"res_return_i SPSC"| B
  D -->|"res_return_i SPSC"| B
  Main -->|"ui_cmd SPSC"| CUI
  CUI -->|"ui_ack SPSC"| Main
```

### Queue ownership

| Queue | Direction | Owner/producer | Consumer |
|---|---|---|---|
| `cmd` | main -> A | main | A |
| `work` | A -> B | A, single producer | B workers, SPMC consumers |
| `done_i` | B worker -> main C | B worker `i` | main C |
| `grep_work_i` | B worker -> D | B worker `i` | D |
| `grep_msg` | D -> C UI | D | `terminal_ui_thread` |
| `grep_msg_return` | C UI -> D | `terminal_ui_thread` | D |
| `grep_cfg` | C UI -> D | `terminal_ui_thread` | D |
| `grep_retire` | C UI -> D | `terminal_ui_thread` | D |
| `retire_node_return` | D -> C UI | D | `terminal_ui_thread` |
| `res_return_i` | C/D -> B worker | C or D | B worker `i` |
| `ui_cmd` | main -> C UI | main | `terminal_ui_thread` |
| `ui_ack` | C UI -> main | `terminal_ui_thread` | main |

SPSC primitives are release/acquire bounded rings with blocking send/recv plus non-blocking try APIs (`src/spsc.c:64-77`, `src/spsc.c:170-283`). SPMC uses per-slot sequence publication and CAS-based non-blocking receive for B workers (`src/spmc.c:27-151`).

## Thread startup and shutdown

```mermaid
sequenceDiagram
  participant M as Main
  participant D as D grep worker
  participant C as C UI thread
  participant B as B workers
  participant A as A traversal

  M->>M: init_defaults and preparse_workers
  M->>D: pipeline_start creates D first
  M->>C: pipeline_start creates C
  M->>B: pipeline_start creates N workers
  M->>A: pipeline_start creates A
  A-->>M: PIPE_RUNNING

  M->>A: cmd root or NULL on shutdown
  A-->>B: work jobs and one EOS job
  B-->>C: done data and one logical EOS
  B-->>D: grep_work data and EOS when root.grep_live
  D-->>C: grep_msg batches and control

  M->>A: shutdown sends NULL via cmd
  M->>A: join
  M->>B: join all B workers
  M->>C: FAR_UI_STOP then join
  M->>D: GREP_CFG_STOP then join
```

Start order is D, C, B, A (`src/pipeline.c:1066-1106`). Shutdown order is A, B, C, D (`src/pipeline.c:1127-1140`). C is joined before D so C can never wait for a D EOS after D has stopped.

Worker count is resolved before `pipeline_start()`: default is online CPU count with floor 1 (`src/pipeline.c:136-146`), `FAR_THREADS` overrides it (`src/pipeline.c:106-117`), and `-j N` is preparsed before startup (`src/main.c:573-594`). Worker records, B thread handles, and SPMC work slots use static storage for `N <= 8` and heap storage above that (`src/pipeline.c:1029-1044`).

## Pipeline lifecycle

```mermaid
stateDiagram-v2
  [*] --> PIPE_STOPPED
  PIPE_STOPPED --> PIPE_STARTING: pipeline_start
  PIPE_STARTING --> PIPE_RUNNING: all threads created
  PIPE_STARTING --> PIPE_STOPPED: rollback
  PIPE_RUNNING --> PIPE_STOPPING: pipeline_shutdown or start failure
  PIPE_STOPPING --> PIPE_STOPPED: joins and state cleanup complete
```

`pipeline_start()` and `pipeline_shutdown()` are idempotent. Startup rollback stops already-created threads in reverse dependency order. Shutdown drains recycling queues and releases dynamic arrays after joins (`src/pipeline.c:936-965`).

## Non-interactive root lifecycle

```mermaid
sequenceDiagram
  participant M as Main
  participant A as A traversal
  participant W as work SPMC
  participant B as B workers
  participant DONE as done SPSC
  participant C as C main consumer

  M->>M: pipeline_run initializes root atomics
  M->>A: cmd root
  A->>A: publish current root and epoch++
  A->>W: jobs
  A->>A: publish total and ROOT_ENUMERATED
  A->>W: one EOS job
  loop until data_results == total and one EOS
    B->>W: try_recv
    B->>DONE: data result or single EOS
    C->>DONE: drain all worker queues
    C->>C: ui_result and ui_result_free
  end
  C-->>M: pipeline_run returns
```

All target kinds use this pipeline:

- `FAR_ROOT_DIR`: A runs `ftw` and emits file jobs.
- `FAR_ROOT_FILE`: A enqueues one explicit file job.
- `FAR_ROOT_FILES`: A enqueues a batch of explicit regular files.
- `FAR_ROOT_STDIN`: A enqueues one stdin job; B reads stdin.
- `FAR_ROOT_MEM`: A enqueues cached `file_ty` entries for the `-c` second pass.

A publishes `root->total`, `ROOT_ENUMERATED`, `ftw_ret`, and the embedded EOS job after enumeration (`src/traverse.c:163-174`). B revalidates `(current_root, epoch)` before processing a job (`src/process.c:642-658`).

## Root phase

```mermaid
stateDiagram-v2
  [*] --> ROOT_STARTING
  ROOT_STARTING --> ROOT_ENUMERATED: A publishes total
  ROOT_ENUMERATED --> ROOT_DRAINING: worker consumed EOS
  ROOT_DRAINING --> ROOT_EOS: all workers done and jobs_done equals total
  ROOT_EOS --> ROOT_DONE: C consumed data results and EOS
  ROOT_DONE --> [*]
```

Exactly one logical EOS is sent only after the EOS token is taken, all workers are done, and `jobs_done == root->total` (`src/process.c:570-590`). Main C returns only after one EOS and `data_results >= root->total` (`src/pipeline.c:1245-1264`).

## Interactive grep lifecycle

```mermaid
sequenceDiagram
  participant M as Main
  participant A as A traversal
  participant B as B workers
  participant D as D grep worker
  participant C as C UI thread

  M->>C: ui_cmd FAR_UI_ROOT
  M->>A: cmd root
  A->>B: work jobs and EOS
  B->>D: grep_work raw results and EOS
  D->>D: cache content and scan
  D->>C: grep_msg MATCH batches
  D->>C: grep_msg EOS
  C->>M: ui_ack
  M->>M: continue with next root or finish
  M->>C: ui_cmd FAR_UI_END
  C->>D: grep_cfg GREP_CFG_FULL
  D->>C: grep_msg DONE
  C->>M: ui_ack
```

Live grep is enabled per root when `MODE_GREP`, `G.grep_collect`, and both stdin/stdout ttys are active (`src/pipeline.c:1217-1218`). In that case B routes raw file result objects to D instead of main C. D caches contents up to half of `MemAvailable`, scans with the current config generation, batches matches, and owns the grep match storage. C renders batches and sends immutable config snapshots to D.

## Grep UI phase

```mermaid
stateDiagram-v2
  [*] --> GREP_UI_LIVE
  GREP_UI_LIVE --> GREP_UI_END_PENDING: FAR_UI_END before EOS
  GREP_UI_LIVE --> GREP_UI_READY: FAR_GREP_EOS before END
  GREP_UI_END_PENDING --> GREP_UI_FINAL: FAR_GREP_EOS
  GREP_UI_FINAL --> GREP_UI_READY: FAR_GREP_DONE with current generation
  GREP_UI_READY --> GREP_UI_LIVE: FAR_UI_ROOT
  GREP_UI_LIVE --> GREP_UI_QUIT: FAR_UI_STOP
  GREP_UI_END_PENDING --> GREP_UI_QUIT: FAR_UI_STOP
  GREP_UI_FINAL --> GREP_UI_QUIT: FAR_UI_STOP
  GREP_UI_READY --> GREP_UI_QUIT: FAR_UI_STOP
  GREP_UI_QUIT --> [*]
```

Edit keys reset the 200 ms rescan debounce (`src/terminal.c:1900-1901`). Stale-generation D results are discarded. STOP always breaks the UI loop and cancels the active root.

## Result and batch recycling

```mermaid
flowchart LR
  B["B worker"] -->|"result_alloc"| Res["far_result_ty"]
  Res -->|"payload"| Consumer["C or D"]
  Consumer -->|"ui_result_free via res_return_i"| B
  D["D grep worker"] -->|"grep_msg SPSC"| CUI["C UI thread"]
  CUI -->|"grep_msg_return SPSC"| D
  CUI -->|"grep_retire SPSC"| D
  D -->|"retire_node_return SPSC"| CUI
```

Result objects are recycled per B worker (`src/process.c:557-568`, `src/ui.c:682-691`). Grep message objects are recycled through `grep_msg_return`. Retired grep match lists are moved from C to D instead of being freed on the UI thread; D frees owners in 4096-owner slices and returns retire nodes to C (`src/terminal.c:1253-1340`, `src/grep_worker.c:637-657`).

## Invariants

- A is the only producer on `work`.
- B workers never write stdout/stderr directly; C and D own UI-facing output.
- Exactly one logical EOS per root is sent to C/D after all data results are published.
- Publish failures are fatal so C/D cannot wait forever for missing results (`src/process.c:587-589`, `src/process.c:714-716`).
- Cancellation flows main/C -> A and B: A stops emitting, B marks queued results canceled, and consumers still drain to EOS.
- Shutdown always joins C before D.
- `-j` must be applied before `pipeline_start()`; post-start `pipeline_set_workers()` calls are ignored.
- SPMC blocking `recv()` is a tested primitive, but B uses `try_recv()` so workers never block forever after queue close.
- Thread creation uses C11 `<threads.h>` by default; TSAN builds define `FAR_USE_PTHREAD=1` and use `pthread_create` (`include/thread_compat.h`).
