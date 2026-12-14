# Dark Factory — Exposure

A team of coding agents planned, built, checked, and shipped this application with no human steering during the run. One dispatch went in. A finished four-stage system came out.

**Result:** all four stages claim their stage on the shipped harness checks, verified in isolated containers. Run time 1 hour 41 minutes, 24 commits, zero human messages after dispatch.

## The factory

Three seats, three mandates, no seat grading its own work:

- **Planner** — owns the plan and the sequence. Dispatches self-contained pieces with named acceptance evidence. Records decisions and blockers. Never writes production code.
- **Builder** — implements one dispatched piece at a time to the specification, commits under its own seat identity, hands the Checker the complete requirements, the committed revision, and produced evidence.
- **Checker** — independently verifies the exact committed revision from a clean build, probes edge behavior, confirms earlier approved behavior still holds. Never fixes code.

Mandates live in [`mandates/`](mandates/). The design, its costs, and how the factory catches bad work are in [`FACTORY.md`](FACTORY.md). The full room session is in `room.json`; model usage is in `usage.json`.

Rules the factory ran under:

- Evidence-based handoffs. Every dispatch names the evidence required; every approval carries evidence the Checker produced itself. Claims without output are rejected.
- Self-contained dispatches. The complete task and specification travel inside each dispatch. No seat is assumed to have read an earlier message.
- Ordered increments, frozen when finished. A later increment's specification is not opened until the current one is Checker-approved.
- Decisions inside the band. Choices are resolved from the specification and recorded with their reasons. Nothing pauses waiting for a human.

## The app

Exposure is a staged system for tracking software exposure over time. Each stage is a self-contained service with its own `Dockerfile` and `RUN.md`:

- **Stage 1** — core exposure records and plan computation.
- **Stage 2** — freezes and yanks: frozen deploys and yanked releases are excluded from plans.
- **Stage 3** — scans, stale-before-floor handling, and import floors from earlier stages.
- **Stage 4** — acceptances with expiry, advisory amendments and withdrawals, late-scan exposure rebuilds, and export.

Later stages import earlier stages under explicit floors, so an upgrade never silently rewrites history. Stages 2–4 also serve an operations dashboard at `/` behind the ops token.

## Run it

Each stage builds and runs the same way:

```bash
cd stage-4
docker build -t exposure-stage4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage4-data:/data exposure-stage4
curl http://127.0.0.1:8080/health
```

Swap `stage-4` for any stage directory. Each stage's `RUN.md` carries its exact commands.

## Repository layout

```
mandates/    seat mandates, exactly as loaded
stage-1/     stage 1 service (Dockerfile, RUN.md, source)
stage-2/     stage 2 service
stage-3/     stage 3 service
stage-4/     stage 4 service
FACTORY.md   how the factory is designed and stood up
room.json    full Band room session, unedited
usage.json   model usage report
```

## License

MIT. See [LICENSE](LICENSE).
