# Good and Bad Pairs

Every Juliet case pairs a flawed function with fixed twins that differ by as little as
possible. This file turns that design into a decision method for hunters and triage, so
a model separates a real flaw from a look-alike. Load it with any `knowledge/cwe/` file.

## The three shapes

| Shape | Source | Sink | Verdict |
|-------|--------|------|---------|
| bad | attacker-controlled | unguarded | Flaw. Report |
| goodG2B (good source to bad sink) | fixed, trusted or validated | unguarded | Safe. Do not report the sink alone |
| goodB2G (bad source to good sink) | attacker-controlled | guarded or safe API | Safe. Do not report the source alone |
| good1, good2 (generic) | n/a | fixed construct, or bad branch unreachable | Safe |

A flaw needs both ends. A dangerous sink with only trusted input is goodG2B. A tainted
source that only reaches safe sinks is goodB2G. Most false positives are one of the two.

## The same sink, three ways (C, CWE-78)

```c
/* bad: network data into a shell */
recv(sock, data + len, sizeof(char) * (100 - len - 1), 0);
execl("/bin/sh", "/bin/sh", "-c", data, NULL);

/* goodG2B: fixed command string, same execl */
strcat(data, "ls -la");
execl("/bin/sh", "/bin/sh", "-c", data, NULL);
```

For CWE-78 Juliet has no B2G form because no sink-side fix is reliable. A family's
Safe Shapes say when a sink-side fix exists.

## The same sink, three ways (Java, CWE-89)

```java
// bad: parameter concatenated into SQL
data = request.getParameter("name");
stmt.executeUpdate("insert into users (status) values ('updated') where name='" + data + "'");

// goodG2B: constant value, same concatenation
data = "foo";
stmt.executeUpdate("... where name='" + data + "'");

// goodB2G: same parameter, bound as a value
PreparedStatement ps = conn.prepareStatement("... where name=?");
ps.setString(1, data);
ps.executeUpdate();
```

## The same sink, three ways (C, CWE-190 then CWE-122 style)

```c
/* bad: input-sized arithmetic with no range check */
fscanf(stdin, "%d", &data);
int result = data * 2;                       /* may overflow */

/* goodG2B: small fixed value */
data = 2;
int result = data * 2;

/* goodB2G: input kept, guard added at the sink */
if (data > INT_MIN / 2 && data < INT_MAX / 2) { int result = data * 2; }
else { printLine("data value is too large to perform arithmetic safely."); }
```

## Decision method

Apply in order. Stop at the first "safe".

1. **Source check (G2B test).** Trace the sink argument back. If every reaching
   definition is a constant, a trusted config value the attacker cannot set, or has
   passed a validator for this CWE, the case is goodG2B. Safe.
2. **Reachability check (good1 test).** If the sink sits behind a guard that resolves
   false, see `control-flow-patterns.md`. Safe, but hand it to the dead-code hunter.
3. **Sink check (B2G test).** If the sink uses a safe API (bound parameter, bounded copy,
   array form of exec, encoded output) or is preceded by a check that matches this CWE
   on every path, the case is goodB2G. Safe.
4. **Otherwise, report.** Cite the source, the sink and the pattern from the map.

## Rules for using the pairs

- **Validators must match the CWE.** HTML encoding does not fix SQL injection. A length
  check does not fix a signed integer underflow. Each family file lists its real
  sanitisers.
- **The check must dominate the sink.** It must run on every path before the sink, with
  the same variable, and the variable must not change between the check and the sink.
  A check on one branch only leaves the other branch bad.
- **Fix in the wrong place is still bad.** Checking the upper bound only, checking after
  use, checking a copy but using the original: all count as unguarded.
- **G2B constants must be truly fixed.** A "constant" read from a file, property, env
  var or database is a source, not a constant. See the family's Sources list.
- **When unsure which shape it is, say so.** Report with `confidence: low` and state the
  missing fact in `reasoning`. Triage settles it.

## Feeding back

Rejected findings in triage are usually a G2B or B2G the hunter missed. When triage
rejects one, add the shape to that family's False Positive Traps, so the next hunter
does not repeat it.
