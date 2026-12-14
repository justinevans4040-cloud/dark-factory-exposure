# The Factory

## Seats
- **Planner** — owns the plan and the sequence, dispatches self-contained pieces with named acceptance evidence, records decisions and blockers, never writes production code. Mandate: `mandates/planner.md`.
- **Builder** — implements one dispatched piece at a time to the specification, commits under its own seat identity, hands the Checker the complete requirements, the committed revision, and produced evidence. Mandate: `mandates/builder.md`.
- **Checker** — independently verifies the exact committed revision from a clean build, probes edge behavior, confirms earlier approved behavior still holds, never fixes code. Mandate: `mandates/checker.md`.
- Harness, model, and effort per seat are stated at the top of each mandate file, exactly as the seat runs.

## Design choices and what they cost
- **Separation of planning, building, and checking.** No seat grades its own work; the seat that wrote the code cannot approve it. Cost: more messages and elapsed time per piece.
- **Evidence-based handoffs.** Every dispatch names the evidence required; every approval carries evidence the Checker produced itself — revision, commands, observed results. Claims without output are rejected. Cost: token spend on reporting, and slower handoffs.
- **Self-contained dispatches.** The complete task and specification text travel inside each dispatch, split into numbered messages when long. No seat is assumed to have read an earlier message. Cost: repeated specification text in the room.
- **Ordered increments, frozen when finished.** A later increment's specification is not opened until the current one is Checker-approved, and a finished increment does not change afterward. Cost: no designing ahead, even when the direction looks obvious.
- **Parallel where independent, serial where shared.** Pieces touching different files run in parallel; pieces touching the same files, and full verification runs, go one at a time. Cost: the Planner spends effort proving independence before dispatching in parallel.
- **Decisions inside the band.** Choices are resolved from the specification and recorded with their reasons in the room. Nothing pauses waiting for a human. Cost: a wrong call gets built and caught in verification instead of being prevented by a question.

## How the factory catches and recovers from bad work
- The Checker rebuilds the exact committed revision from a clean state and exercises it directly, including invalid input, repeated operations, boundary values, and restart behavior.
- Rejections carry the specification requirement, the observed behavior, and reproduction steps. The Planner re-plans the fix as a new dispatch carrying that evidence; the Builder fixes the named cause and hands off a new revision with fresh evidence.
- Scope creep, silent plan changes, unlisted assumptions, and work shaped to visible tests instead of the specification are rejected back through the Planner.
- A piece rejected twice for the same cause gets a changed approach in the re-dispatch, not a repeated instruction.
- If a piece cannot proceed, the Planner records the blocker and its evidence as that piece's outcome and dispatches whatever independent work remains.

## Measured time and model spend
- Submitted run: December 14, 2026. First commit 10:50 AM PST, final commit 12:31 PM PST — 1 hour 41 minutes wall-clock, 24 commits, four stages.
- Seats ran on Cursor (ACP). Cursor sessions do not appear in `usage.json`, which reads Claude Code and Codex logs only; it therefore reports zero sessions. Model spend for the Cursor seats is recorded in the room session (`room.json`).

## Standing it up
1. Create three seats — Planner, Builder, Checker — each with its own seat identity and its own Git name and email.
2. Load each seat's mandate from `mandates/`. Fill in the harness, model, and effort lines exactly as each seat runs.
3. Prepare permissions for the result checkout, Git, container builds, and browser checks. Keep credentials outside the result repository.
4. Confirm direct @handle messages reach each seat and each seat can reply. The Planner adds every seat to the room before the first handoff.
5. Dispatch the task to the Planner with absolute paths. That dispatch is the only human input; from there the band resolves choices itself and reports at the end.
