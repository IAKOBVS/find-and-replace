---------------------------- MODULE SPMC ----------------------------
\* Bounded single-producer/multi-consumer ticket queue, abstracting
\* include/spmc.h. Each slot carries the implementation's sequence
\* number: a free slot i of generation g has seq = g*Cap + i, a published
\* item g has seq = g + 1. Consumers reserve tickets by advancing head
\* before the item is available (blocking recv), or claim and complete
\* atomically (try_recv). The model ignores memory order, backoff and
\* channel close; it checks the capacity/ownership invariants only.
EXTENDS Naturals, Integers, Sequences, FiniteSets, TLC

CONSTANTS Cap, MaxItems, Consumers

ASSUME Cap \in {2, 3}
ASSUME MaxItems \in 1..4
ASSUME Consumers \in {1, 2}

VARIABLES tail, head, slots, claimed, done, consumed

vars == <<tail, head, slots, claimed, done, consumed>>

TypeOK ==
    /\ tail \in 0..MaxItems
    /\ head \in 0..MaxItems + Consumers
    /\ slots \in [0..Cap - 1 -> 0..MaxItems + Cap]
    /\ claimed \in [1..Consumers -> ({-1} \cup (0..(MaxItems + Consumers - 1)))]
    /\ done \subseteq 0..MaxItems - 1
    /\ consumed \in Seq(0..MaxItems - 1)

Init ==
    /\ tail = 0
    /\ head = 0
    /\ slots = [i \in 0..Cap - 1 |-> i]
    /\ claimed = [c \in 1..Consumers |-> -1]
    /\ done = {}
    /\ consumed = <<>>

\* Producer publishes item `tail` once its slot is free for generation tail.
Send ==
    /\ tail < MaxItems
    /\ slots[tail % Cap] = tail
    /\ slots' = [slots EXCEPT ![tail % Cap] = tail + 1]
    /\ tail' = tail + 1
    /\ UNCHANGED <<head, claimed, done, consumed>>

\* Blocking recv: reserve the next ticket first, then wait for its item.
Claim(c) ==
    /\ claimed[c] = -1
    /\ head < MaxItems + Consumers
    /\ claimed' = [claimed EXCEPT ![c] = head]
    /\ head' = head + 1
    /\ UNCHANGED <<tail, slots, done, consumed>>

\* The reserved ticket's item is published: read it, recycle the slot.
Complete(c) ==
    /\ claimed[c] # -1
    /\ slots[claimed[c] % Cap] = claimed[c] + 1
    /\ slots' = [slots EXCEPT ![claimed[c] % Cap] = claimed[c] + Cap]
    /\ done' = done \cup {claimed[c]}
    /\ consumed' = Append(consumed, claimed[c])
    /\ claimed' = [claimed EXCEPT ![c] = -1]
    /\ UNCHANGED <<tail, head>>

\* Non-blocking recv: claim and complete atomically iff the item is published.
TryRecv(c) ==
    /\ claimed[c] = -1
    /\ slots[head % Cap] = head + 1
    /\ slots' = [slots EXCEPT ![head % Cap] = head + Cap]
    /\ done' = done \cup {head}
    /\ consumed' = Append(consumed, head)
    /\ head' = head + 1
    /\ UNCHANGED <<tail, claimed>>

Next ==
    Send \/ (\E c \in 1..Consumers : Claim(c) \/ Complete(c) \/ TryRecv(c))

Spec == Init /\ [][Next]_vars

\* Tickets held by consumers that are waiting for their item.
Pending == {claimed[c] : c \in 1..Consumers} \ {-1}

\* Every ticket is reserved at most once: completed + pending = 0..head-1.
ClaimPrefix == done \cup Pending = 0..head - 1

\* ... and no two consumers hold the same ticket.
ClaimUnique ==
    Cardinality(Pending) = Cardinality({c \in 1..Consumers : claimed[c] # -1})

\* No item is ever delivered twice.
NoDup ==
    \A i, j \in 1..Len(consumed) : i < j => consumed[i] # consumed[j]

\* Every completed ticket was produced, and each item is recorded exactly once.
NoLoss ==
    /\ done \subseteq 0..tail - 1
    /\ \A v \in 0..MaxItems - 1 :
           (Len(SelectSeq(consumed, LAMBDA x : x = v)) = 1) <=> v \in done

\* A consumer waits for at most one ticket and never reserves past the
\* producer's outstanding work: head <= tail + Consumers.
BoundedTickets ==
    /\ head <= tail + Consumers
    /\ \A c \in 1..Consumers : claimed[c] # -1 => claimed[c] \in 0..head - 1

\* Slot sequence numbers stay in their generation lattice: a published slot
\* holds a produced, unconsumed item; a free slot is at most Cap-1 ahead of
\* the producer and its previous generation was consumed.
SlotInv ==
    \A i \in 0..Cap - 1 :
        /\ (slots[i] % Cap = i) \/ (slots[i] % Cap = (i + 1) % Cap)
        /\ (slots[i] % Cap = (i + 1) % Cap =>
               /\ slots[i] - 1 < tail
               /\ slots[i] - 1 \notin done)
        /\ (slots[i] % Cap = i =>
               /\ slots[i] <= tail + Cap - 1
               /\ (slots[i] >= Cap => slots[i] - Cap \in done))

\* Once the producer is done, every ticket is claimed and every consumer is
\* idle, nothing was lost.
TerminalNoLoss ==
    (tail = MaxItems /\ head = tail /\ \A c \in 1..Consumers : claimed[c] = -1)
        => Len(consumed) = MaxItems

=============================================================================
