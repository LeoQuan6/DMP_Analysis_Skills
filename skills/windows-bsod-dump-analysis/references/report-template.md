# BSOD Report Template

Use this structure unless the user requests another format.

```markdown
## Conclusion

Most likely root cause: <driver/program/device/hardware class>
Confidence: <High|Medium|Low>

<One concise paragraph explaining why.>

## Key Evidence

- Bugcheck: `<code> <name>` with parameters `<p1> <p2> <p3> <p4>`.
- Faulting context: <instruction/module/thread/process/trap/context details>.
- Suspect module/device: `<module.sys>` <vendor/version/timestamp/path>.
- Corroboration: <blackbox/event/repeated dumps/recent changes/hardware logs>.
- Limitations: <minidump missing data/bad symbols/single dump/no host logs>.

## What This Means

<Explain whether this is most consistent with a driver conflict, memory corruption, storage/GPU/CPU/power problem, or unresolved evidence. Distinguish proof from inference.>

## Recommended Actions

1. <Most targeted fix or isolation step.>
2. <Second step.>
3. <Validation step or additional data to collect.>

## Commands/Artifacts Reviewed

- <debugger-output.txt, !analyze -v, lmvm, System events, driver inventory, etc.>
```

If the cause is uncertain, replace the conclusion with ranked hypotheses and state exactly what evidence would promote or eliminate each hypothesis.
