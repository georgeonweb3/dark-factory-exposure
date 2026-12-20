# FACTORY.md — Exposure, built by the Mandate factory

A dark factory built on BAND: five coding-agent seats with generic mandates
plan, build, test, attack, and ship a finished app with no human steering.
No agent can declare done. The test suite and the clean-container gate decide.

## The result

- Task: Exposure — a backend tracking which software a fleet runs, which
  security advisories it is exposed to, and what to patch each day
  (Starfield Labs x BAND Dark Factory, Dec 14–21, 2026).
- Stages shipped in this repository: stage-1/ (complete, buildable folder:
  app.py, Dockerfile, RUN.md, requirements.txt, README.md). Stages 2–4 are
  optional in the submission form and are not claimed here.
- Human interventions during the run: 1 dispatch paste (Dec 14, 18:41 WAT,
  room message 8972edf9), zero steering messages after it. The factory stack
  was restarted by the human operator on Dec 20 after a VM outage took the
  seats offline; no task guidance was sent with the restart.
- Practice run before kickoff: the same five seats built and attacked a
  word-frequency CLI (4/4 unit tests green, critic report: 0 defects),
  proving the handoff loop before the real task landed.
- Room transcript: room.json (4,895 messages, Dec 1–20, 2026, exported
  Dec 20 via the BAND human API).
- Model usage: usage.json.

## The band

| Seat | Mandate | Runtime | Model | Owns |
|---|---|---|---|---|
| Coordinator | mandates/coordinator.md | OpenCode via BAND | gemini-3.1-flash-lite | Plan, board, re-planning |
| Builder | mandates/builder.md | OpenCode via BAND | gemini-3.5-flash-lite | Implementation, green suite |
| Test Author | mandates/test-author.md | OpenCode via BAND | gemini-3.1-flash-lite | Tests as the contract |
| Critic | mandates/critic.md | OpenCode via BAND | gemini-3.5-flash-lite | Adversarial defects, blocks with evidence |
| Integrator | mandates/integrator.md | OpenCode via BAND | gemini-3.1-flash-lite | Clean-container gate, packaging, handoff |

Mandates are generic by design: no task-specific detail appears in any of
them. The job brief pasted into the room at kickoff is the only place task
detail lives. Another team building something completely different could
run these mandates unchanged.

Seats run on free-tier flash-lite models through a localhost shim with
per-model pacing (500 requests/day/model free quota). The factory shape —
separation of duties, tests as contract, critic with veto, integrator gate —
is the product; the models are deliberately small and cheap.

## How work flows

1. The job is pasted into the room. The Coordinator posts a stage plan and
   board tasks with acceptance criteria, one owning seat each.
2. The Test Author turns criteria into tests. The Builder implements in
   small changes, keeping the suite green, and posts evidence per task.
3. The Critic attacks every "done": boundary and hostile inputs, a clean
   rebuild, a line-by-line check against the brief. Defects become board
   tasks and then tests.
4. The Integrator runs the gate: clean-container build, run with no
   outbound network, full suite, main user journey. Red gate, no handoff.
5. The handoff summary states what was built, the gate evidence, and one
   real weakness with its fix.

## What is real and what is not

| Layer | Real | Not real / limit |
|---|---|---|
| Agents | Five BAND seats, own mandates, own models | Seats flap on VM restarts; Dec 14–20 had a multi-day outage |
| Models | Free-tier flash-lite via localhost shim, paced | Small models; stage-1 only, stages 2–4 not claimed |
| Code | stage-1/ written by the Builder seat in the room | Human operator packaged this repo; no hand-written app code |
| Room | room.json full transcript export | Includes practice-run traffic before kickoff |
| Human role | Pasted the job, watched, restarted stack Dec 20 | No steering messages during the run |

## Run it yourself

See stage-1/RUN.md: docker build, then docker run with no outbound network
at runtime. The demo video shows the factory at work in its BAND room.
