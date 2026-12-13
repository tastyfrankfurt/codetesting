# Concurrency

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive
Traps.

## Scope

Two or more threads, processes, requests or signal handlers touching the same state
with no ordering between them: race conditions (CWE-362) including check-then-act on
shared data and business-logic races across requests, races within a thread (366),
singleton and double-checked locking without synchronisation (543, 609), unsynchronised
shared fields (567), signal handler races and non-reentrant calls in handlers (364, 479,
663, 828), thread API misuse (572, 383), and missing or wrong use of a shared resource's
lock (820, 821). File check-then-use (367) is owned by path-and-files, lock pairing and
deadlock by resource-and-errors; both are referenced.

## Sources

Mostly structural: the finding is two code paths and a shared location, not a taint
flow. Start from shared state: globals, statics, class fields of singletons, module
level caches, DB rows or files that several requests update, and anything a signal
handler touches. Untrusted input matters when an attacker can time or repeat requests
(double-spend, coupon reuse, limit bypass). Juliet's good variants serialise access with
a lock or make the data thread-local.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `shared-state.md` | 362, 366, 543, 567, 609, 820, 821 | lock-or-thread | Shared fields, singletons, lazy init, check-then-act, request races on stored data |
| `signals.md` | 364, 479, 663, 828 | lock-or-thread | Signal handlers, reentrancy, async-signal-safe calls |
| `thread-api.md` | 572, 383 | lock-or-thread | Thread start, run and pool misuse |
| `../resource-and-errors/locks.md` | 667, 764, 765, 832, 833 | lock-or-thread | Lock pairing, ordering and deadlock. Owned by resource-and-errors |
| `../path-and-files/temp-and-race.md` | 367 | file-path | File check-then-use. Owned by path-and-files |

## Rules across sub-files

- Name both sides: the two code paths, the shared location, and the interleaving that
  breaks the invariant. A finding with one side only is `low` confidence.
- Say what runs concurrently and why: thread pool, async workers, multiple processes
  behind a load balancer, signal delivery. Single-threaded code with no `await` or
  signal handler has no race.
- Rate by effect: money, quotas, auth state and memory safety outrank counters and logs.

## Juliet Cases Studied

CWE366_Race_Condition_Within_Thread (C: two threads incrementing a global without a
lock), CWE364_Signal_Handler_Race_Condition (C: handler and main both use a global
pointer), CWE479_Signal_Handler_Use_of_Non_Reentrant_Function (C: `printf` or `malloc`
in a handler), CWE543_Use_of_Singleton_Pattern_Without_Synchronization_in_Multithreaded_
Context (J), CWE567_Unsynchronized_Access_to_Shared_Data (J: a static field written by
servlet requests), CWE609_Double_Checked_Locking (J), CWE572_Call_to_Thread_run_instead_
of_start (J), CWE383_J2EE_Bad_Practices_Direct_Use_of_Threads (J), CWE367_TOC_TOU
(owned by path-and-files). CWE-362, 663, 820, 821 and 828 come from CWE guidance.
Worked twins in seven languages: `skills/dataflow-mapper/examples/relay-app/`. Read as
text for shape only.
