# Control-flow Patterns

Juliet variants 02 to 22 wrap the same flaw in conditions. The question is always: can
the sink line run with the tainted value? Load this when tracing guards, or when the
dead-code hunter must decide whether a branch is reachable.

## The Juliet guard ladder

Each step makes the guard one hop harder to resolve. C forms first, Java forms second.

| Variant | C guard | Java guard | Pattern id |
|---------|---------|-----------|------------|
| 02 | `if(1)` / `if(0)` | `if(true)` / `if(false)` | `guarded-by-literal` |
| 03 | `if(5==5)` / `if(5!=5)` | same | `guarded-by-literal` |
| 04 | `if(STATIC_CONST_TRUE)` | `if(PRIVATE_STATIC_FINAL_TRUE)` | `guarded-by-constant` |
| 05 | `if(staticTrue)` | `if(privateTrue)` | `guarded-by-variable` |
| 06 | `if(STATIC_CONST_FIVE==5)` | `if(PRIVATE_STATIC_FINAL_FIVE==5)` | `guarded-by-constant` |
| 07 | `if(staticFive==5)` | `if(privateFive==5)` | `guarded-by-variable` |
| 08 | `if(staticReturnsTrue())` | `if(privateReturnsTrue())` | `guarded-by-call` |
| 09 | `if(GLOBAL_CONST_TRUE)` | `if(IO.STATIC_FINAL_TRUE)` | `guarded-by-constant` |
| 10 | `if(globalTrue)` | `if(IO.staticTrue)` | `guarded-by-variable` |
| 11 | `if(globalReturnsTrue())` | `if(IO.staticReturnsTrue())` | `guarded-by-call` |
| 12 | `if(globalReturnsTrueOrFalse())` | `if(IO.staticReturnsTrueOrFalse())` | `guarded-by-unknown` |
| 13 | `if(GLOBAL_CONST_FIVE==5)` | `if(IO.STATIC_FINAL_FIVE==5)` | `guarded-by-constant` |
| 14 | `if(globalFive==5)` | `if(IO.staticFive==5)` | `guarded-by-variable` |
| 15 | `switch(6)` with the sink in `case 6` | same | `guarded-by-literal` |
| 16 | `while(1) { ...; break; }` | `while(true)` | `guarded-by-literal` |
| 17 | `for(i = 0; i < 1; i++)` | same | `guarded-by-literal` |
| 18 | `goto sink;` | labelled block or break | `goto-or-jump` |
| 21 | static flag set before calling the sink function | private boolean field | `flag-in-function` |
| 22 | global flag, sink in file `b` | public static field in another class | `flag-cross-file` |

## Shape of a guarded case

```c
void CWE78_..._08_bad() {
    char *data = dataBuffer;
    if (staticReturnsTrue()) {          /* always true: this branch runs */
        recv(sock, data + len, ...);    /* source */
    }
    if (staticReturnsTrue()) {
        execl(SHELL, SHELL, "-c", data, NULL);   /* sink runs with tainted data */
    }
}
/* goodG2B1: first guard is staticReturnsFalse(), else branch copies a fixed string */
/* goodG2B2: both guards true, but the source branch writes a fixed string */
```

```java
public void bad() throws Throwable {
    String data = null;
    if (IO.staticReturnsTrueOrFalse()) {    // variant 12: cannot be resolved
        data = request.getParameter("name");  // source
    } else {
        data = "foo";                         // safe value
    }
    IO.getDBConnection().createStatement()
        .execute("select * from users where name='" + data + "'");  // sink
}
```

## Tracing rules

1. **Resolve the guard to a value if you can.** Literals, `const`, `static final`, and
   macros are fixed. Follow one hop into a helper function or another file before you
   give up. Cite the line that fixes the value.
2. **Mutable statics and globals need a write check.** `staticTrue` and `IO.staticTrue`
   are constant only if nothing writes them. Search for writes. If none, treat as fixed.
   If any writes exist, treat as `guarded-by-unknown`.
3. **Unknown guard means both branches can run.** Analyse the bad branch as reachable.
   Variant 12 exists to catch tools that assume either branch is dead.
4. **Source and sink can sit behind different guards.** The flaw needs both guards true
   on the same execution. Two independent constant-true guards still make the path real.
5. **Loops that run once are straight-line code.** Treat `while(1){...break;}` and a
   single-pass `for` as `direct` for reachability, but record the pattern.
6. **Flags passed in (21, 22) are inter-procedural.** Find every caller and the flag value
   each passes. The sink is reachable if any caller passes the enabling value.
7. **A guard can be the sanitiser.** `if (len < sizeof(buf))` is a guard and a fix.
   Record it in `sanitisers`, not only as control flow.

## Reachability verdicts

| Verdict | When | Effect on findings |
|---------|------|--------------------|
| reachable | Guard resolves true, or is unknown | Sink analysed normally |
| unreachable | Guard resolves false with a cited constant and no writes | No vuln finding. Record in `unreached` for the dead-code hunter |
| conditional | Reachable only under a config, build flag or caller | Report with that condition stated, lower confidence |

## Traps

- `#ifdef`, `OMITBAD`, feature flags and build profiles decide reachability too. Say
  which build you assumed.
- A constant-false guard around dangerous code is dead code today and a flaw after a
  one-line change. The dead-code hunter reports it as `info`, not as a vulnerability.
- A guard that looks constant but reads a value from a file, env var or network is not
  constant. That is often how backdoors and logic bombs hide. See
  `knowledge/cwe/malicious-code.md`.
