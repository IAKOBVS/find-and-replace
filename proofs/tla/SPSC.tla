---------------------------- MODULE SPSC ----------------------------
\* Bounded single-producer/single-consumer ring buffer, abstracting
\* include/spsc.h: head/tail are monotone counters, a slot may be reused
\* only after the consumer advances head, and items are delivered FIFO.
\*
\* The model deliberately ignores memory order, backoff and the closed
\* flag: it checks the index/capacity/FIFO invariants only.
EXTENDS Naturals, Integers, Sequences, FiniteSets

CONSTANTS Cap, MaxItems

ASSUME Cap \in {2, 3}
ASSUME MaxItems \in 1..8

VARIABLES head, tail, slots, produced, consumed

vars == <<head, tail, slots, produced, consumed>>

None == -1

TypeOK ==
    /\ head \in Nat
    /\ tail \in Nat
    /\ slots \in [0 .. Cap - 1 -> Nat \cup {None}]
    /\ produced \in Seq(Nat)
    /\ consumed \in Seq(Nat)

Init ==
    /\ head = 0
    /\ tail = 0
    /\ slots = [i \in 0 .. Cap - 1 |-> None]
    /\ produced = <<>>
    /\ consumed = <<>>

\* Producer publishes value tail (unique per item) into the free slot.
Produce ==
    /\ tail - head < Cap
    /\ slots[tail % Cap] = None
    /\ slots' = [slots EXCEPT ![tail % Cap] = tail]
    /\ produced' = Append(produced, tail)
    /\ tail' = tail + 1
    /\ UNCHANGED <<head, consumed>>

\* Consumer takes the oldest slot and frees it.
Consume ==
    /\ head < tail
    /\ slots[head % Cap] # None
    /\ consumed' = Append(consumed, slots[head % Cap])
    /\ slots' = [slots EXCEPT ![head % Cap] = None]
    /\ head' = head + 1
    /\ UNCHANGED <<tail, produced>>

Next == Produce \/ Consume

\* Bound the number of items ever produced so TLC terminates quickly.
StateConstraint == tail <= MaxItems

Spec == Init /\ [][Next]_vars

\* Every produced item is delivered exactly once, in order.
FIFO == consumed = SubSeq(produced, 1, Len(consumed))

\* The ring never holds more than Cap items and head never passes tail.
Bounded == head <= tail /\ tail - head <= Cap

\* A slot is either empty or holds an item that was produced but not consumed.
SlotContents ==
    \A i \in 0 .. Cap - 1 :
        slots[i] = None \/ (slots[i] \in Nat /\ slots[i] < tail /\ slots[i] >= head)

=============================================================================
