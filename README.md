# Dark Factory — Exposure (Mandate factory)

Entry for the Starfield Labs x BAND Dark Factory Hackathon (Dec 14–21, 2026).

**A factory where no agent can declare done — only the test suite and the
clean-container gate can — built and run by five BAND seats on free-tier
flash-lite models, with one human dispatch and zero steering.**

## Layout

- `FACTORY.md` — the factory description and run record.
- `mandates/` — the five generic seat mandates (Coordinator, Builder,
  Test Author, Critic, Integrator). No task-specific detail in any of them.
- `stage-1/` — the Exposure service the factory built (FastAPI + SQLite):
  app.py, Dockerfile, RUN.md, requirements.txt, README.md.
- `room.json` — full BAND room transcript export (4,895 messages).
- `usage.json` — model usage record.

## The gate

The service builds and runs from a clean container with no outbound
network at runtime. See `stage-1/RUN.md`.

## Status

Stage-1 shipped. Stages 2–4 are optional in the submission form and are
not claimed. Honest limits are in FACTORY.md ("What is real and what is
not"), including a multi-day seat outage after kickoff.
