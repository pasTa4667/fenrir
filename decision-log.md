# Decision log: autonomous M1 run

Decisions taken without asking during the autonomous M1 run (`/build auto`, 2026-12-17).
Felix asked for them to be logged here instead of stopping, for review after M1.
Each entry: what was decided, why, and where it lives. Newest last.

| # | Task | Decision | Why / where |
|---|---|---|---|
| 1 | M1.10 | Felix's "I approve the current outstanding decisions" is recorded as approval of SPEC-upstream §11 (1–9), plus the matching ARCHITECTURE §7 and SPEC-dns-wire §5 edits. | Commit `docs(upstream): …` |
| 2 | all | **No pushes.** Checkpoints C–F say "Felix has reviewed → push". Pushing can't be undone with `git revert`, and the review hasn't happened, so every checkpoint's push and hosted-CI check is left for Felix. | tasks/todo.md checkpoint notes |
| 3 | all | Felix's per-chunk review gate is replaced by this log; each task is committed once its gate passes. | `/build auto` |
