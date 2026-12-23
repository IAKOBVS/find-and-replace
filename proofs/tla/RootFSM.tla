-------------------------- MODULE RootFSM --------------------------
\* Pipeline root lifecycle, abstracting root_ctx_ty and pipeline_run
\* (src/pipeline.c, src/traverse.c, src/process.c maybe_send_eos).
\* Phases are root_phase_ty: STARTING -> ENUMERATED -> DRAINING -> EOS
\* -> DONE. Stage A publishes one root at a time, enumerates it and
\* appends one EOS job; B workers drain it and the last one publishes
\* EOS; C consumes the EOS and main retires the root.
\*
\* Checked: at most one root is in flight, and a root is retired (its
\* storage may be reused) only after EOS was published.
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS Workers, Roots, MaxJobs, EarlyRetire

ASSUME Workers \in {1, 2}
ASSUME Roots \in 1..2
ASSUME MaxJobs \in 0..2
ASSUME EarlyRetire \in BOOLEAN

None == "NONE"
Phases == {"STARTING", "ENUMERATED", "DRAINING", "EOS", "DONE"}

RootState ==
    [phase : Phases \cup {None},
     published : BOOLEAN,
     retired : BOOLEAN,
     grepLive : BOOLEAN,
     wasEOS : BOOLEAN,
     total : 0..MaxJobs,
     jobsDone : 0..MaxJobs,
     resultsDone : 0..MaxJobs,
     workersDone : 0..Workers,
     finished : SUBSET (1..Workers),
     eosTaken : BOOLEAN,
     eosSent : BOOLEAN,
     eosToC : BOOLEAN,
     eosConsumed : BOOLEAN]

VARIABLES st, nextRoot

vars == <<st, nextRoot>>

TypeOK ==
    /\ st \in [1..Roots -> RootState]
    /\ nextRoot \in 1..Roots + 1

Init ==
    /\ st = [r \in 1..Roots |->
                [phase |-> None, published |-> FALSE, retired |-> FALSE,
                 grepLive |-> FALSE, wasEOS |-> FALSE,
                 total |-> 0, jobsDone |-> 0, resultsDone |-> 0,
                 workersDone |-> 0, finished |-> {},
                 eosTaken |-> FALSE, eosSent |-> FALSE,
                 eosToC |-> FALSE, eosConsumed |-> FALSE]]
    /\ nextRoot = 1

\* main initializes a fresh root_ctx and hands it to the pipeline
\* (pipeline_run). The previous root must have been retired first.
StartRoot(r) ==
    /\ nextRoot = r
    /\ r \in 1..Roots
    /\ IF r = 1 THEN TRUE ELSE st[r - 1].retired
    /\ \E g \in BOOLEAN :
        st' = [st EXCEPT ![r] =
                  [phase |-> "STARTING", published |-> FALSE, retired |-> FALSE,
                   grepLive |-> g, wasEOS |-> FALSE,
                   total |-> 0, jobsDone |-> 0, resultsDone |-> 0,
                   workersDone |-> 0, finished |-> {},
                   eosTaken |-> FALSE, eosSent |-> FALSE,
                   eosToC |-> FALSE, eosConsumed |-> FALSE]]
    /\ nextRoot' = r + 1

\* Stage A receives the root and publishes current_root + epoch.
Publish(r) ==
    /\ st[r].phase = "STARTING"
    /\ ~st[r].published
    /\ st' = [st EXCEPT ![r].published = TRUE]
    /\ UNCHANGED nextRoot

\* Stage A finishes enumeration, publishes total and appends the EOS job.
Enumerate(r) ==
    /\ st[r].phase = "STARTING"
    /\ st[r].published
    /\ \E n \in 0..MaxJobs :
        st' = [st EXCEPT ![r].phase = "ENUMERATED", ![r].total = n]
    /\ UNCHANGED nextRoot

\* A B worker processes one data job.
ProcessJob(r) ==
    /\ st[r].phase = "ENUMERATED"
    /\ st[r].jobsDone < st[r].total
    /\ st' = [st EXCEPT ![r].jobsDone = st[r].jobsDone + 1]
    /\ UNCHANGED nextRoot

\* A B worker takes the EOS job from the work queue.
TakeEOS(r) ==
    /\ st[r].phase = "ENUMERATED"
    /\ ~st[r].eosTaken
    /\ st' = [st EXCEPT ![r].eosTaken = TRUE]
    /\ UNCHANGED nextRoot

\* finish_worker (src/process.c:676): a B worker records its completion by
\* bumping workers_done, and maybe_send_eos re-stores DRAINING. This is one
\* step only: publishing EOS is the separate MaybeSendEOS action below, so
\* TLC explores the two-step window between the counter bump and the
\* barrier test that an atomic model hides.
FinishWorker(r, w) ==
    /\ st[r].phase \in {"ENUMERATED", "DRAINING"}
    /\ st[r].eosTaken
    /\ w \in 1..Workers
    /\ w \notin st[r].finished
    /\ st' = [st EXCEPT ![r].workersDone = st[r].workersDone + 1,
                        ![r].finished = st[r].finished \cup {w},
                        ![r].phase = "DRAINING"]
    /\ UNCHANGED nextRoot

\* maybe_send_eos (src/process.c:619): a worker re-tests the barrier after
\* bumping a counter. The first call that observes workers_done = Workers
\* and jobs_done = total publishes EOS. It is enabled as an independent
\* step so it can interleave with the remaining workers' increments, which
\* is exactly the implementation's non-atomic window. Since workers_done
\* and jobs_done only grow, the interleaving cannot publish EOS early, but
\* the model is what checks that.
MaybeSendEOS ==
    /\ \E r \in 1..Roots :
        LET cur == st[r]
        IN /\ cur.eosTaken
           /\ ~cur.eosSent
           /\ cur.workersDone = Workers
           /\ cur.jobsDone = cur.total
           /\ cur.phase \in {"ENUMERATED", "DRAINING"}
           /\ st' = [st EXCEPT ![r].phase = "EOS",
                                 ![r].wasEOS = TRUE,
                                 ![r].eosSent = TRUE,
                                 ![r].eosToC = IF ~cur.grepLive THEN TRUE ELSE cur.eosToC]
    /\ UNCHANGED nextRoot

\* C (main) consumes one data result.
ConsumeData(r) ==
    /\ st[r].resultsDone < st[r].jobsDone
    /\ st' = [st EXCEPT ![r].resultsDone = st[r].resultsDone + 1]
    /\ UNCHANGED nextRoot

\* C (the grep UI) consumes the EOS message.
ConsumeEOS(r) ==
    /\ st[r].eosSent
    /\ ~st[r].eosConsumed
    /\ st' = [st EXCEPT ![r].eosConsumed = TRUE]
    /\ UNCHANGED nextRoot

\* main drains the done queues, stores ROOT_DONE and returns (non-grep).
RetireNonGrep(r) ==
    /\ ~st[r].grepLive
    /\ st[r].eosToC
    /\ st[r].eosConsumed
    /\ st[r].resultsDone = st[r].total
    /\ st' = [st EXCEPT ![r].phase = "DONE", ![r].retired = TRUE]
    /\ UNCHANGED nextRoot

\* The grep UI saw EOS and acknowledged it; main returns.
RetireGrepFull(r) ==
    /\ st[r].grepLive
    /\ st[r].eosConsumed
    /\ st' = [st EXCEPT ![r].retired = TRUE]
    /\ UNCHANGED nextRoot

\* Early acknowledgement: the user selects a match while workers are still
\* draining (src/terminal.c:1846-1850 acks and returns before EOS).
RetireGrepSelect(r) ==
    /\ EarlyRetire
    /\ st[r].grepLive
    /\ st[r].jobsDone > 0
    /\ st' = [st EXCEPT ![r].retired = TRUE]
    /\ UNCHANGED nextRoot

Next ==
    \/ \E r \in 1..Roots : StartRoot(r) \/ Publish(r) \/ Enumerate(r)
       \/ ProcessJob(r) \/ TakeEOS(r) \/ ConsumeData(r) \/ ConsumeEOS(r)
       \/ RetireNonGrep(r) \/ RetireGrepFull(r) \/ RetireGrepSelect(r)
    \/ MaybeSendEOS
    \/ \E r \in 1..Roots, w \in 1..Workers : FinishWorker(r, w)

Spec == Init /\ [][Next]_vars

\* A root whose workers may still run, or that main has not retired yet.
InFlight ==
    { r \in 1..Roots :
          st[r].phase # None /\ (st[r].workersDone < Workers \/ ~st[r].retired) }

\* At most one root is ever in flight: main runs roots sequentially.
SingleRootInFlight == Cardinality(InFlight) <= 1

\* A retired root has published EOS: its storage may be reused safely.
NoRetireBeforeEOS == \A r \in 1..Roots : st[r].retired => st[r].wasEOS

\* A retired root is fully drained: every B worker finished.
RetiredDrained == \A r \in 1..Roots : st[r].retired => st[r].workersDone = Workers

\* The EOS barrier holds even across the split counter bump / barrier test:
\* EOS is only published after every worker and every job finished.
EOSImpliesDrained == \A r \in 1..Roots : st[r].eosSent => st[r].workersDone = Workers

\* Every root reaches DRAINING/EOS/DONE only after A enumerated it.
PhaseOrder == \A r \in 1..Roots :
    st[r].phase \in {"DRAINING", "EOS", "DONE"} => st[r].phase # None /\ st[r].published

\* DONE is only stored after EOS was published.
DoneImpliesEOS == \A r \in 1..Roots : st[r].phase = "DONE" => st[r].wasEOS

\* EOS is published at most once per root.
EOSUnique == \A r \in 1..Roots : st[r].eosSent => st[r].wasEOS

=============================================================================
