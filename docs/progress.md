# Custos — Progress Log

Plain-language record of what has actually been built, how it works, and why it matters — for tracking Custos as a project, not just as code. Updated after every phase completion and every push to `origin`. Newest entry on top.

This is not the technical handover (that's section 0 of `CLAUDE.md`, written for a future Claude session). This is written for a person tracking the state of the startup.

---

## 2026-11-30 — The dashboard can sign people in and answer for them, behind the scenes

**Commit:** on branch `feat/dashboard-backend` (Phase 8b, step 8b), pushed 2026-11-30 as a pull request.

**What shipped:** the dashboard's own server, the part the new page will talk to. A person can now sign in to the dashboard with the company login (`alice` in the demo), and the server answers four questions for them: what is wrong right now, who may do what, what happened (with the audit record checked), and, for someone with no agents yet, the first steps. Today's page is unchanged and still works exactly as before; the new page that uses all this is the next step.

**How it works, in plain words:** signing in uses the same company login as `custos login`. When the person comes back from it, the dashboard collects a read-only key for them and keeps it in its own memory, behind a random cookie in their browser; the key itself never reaches the browser and is never written to a log or to disk. Someone not signed in gets nothing at all. The key can only look, never change anything, and it only sees what that person's group may see: a group allowed to read the audit record but not cut-offs sees the rest in grey words, never a false "All clear". Every question to a service gives up after a few seconds, so a service that hangs shows as "not answering for 40 s" with the last good answer greyed "as of 14:05". Several open tabs share one set of reads instead of multiplying them. The top line now also names the newest cut-off ("billing-bot was cut off 5 s ago by alice@company.com"), shows forged or broken passes as one grey line, and each refusal points to its exact entry in the proof.

**One change to an agreed screen:** the audit record is sealed with a key, and the dashboard now trusts only the seal key it was set up with, never whatever key the audit service happens to show. If none is set, or the record is sealed with a different one, the proof screen says "Needs a person", shows the key it saw, and says to check it with whoever runs the audit service and add it to the dashboard's setting (`DASHBOARD_AUDIT_SEAL_KEYS`). The demo and the container stack set it for you.

**Why it matters:** this is the secure half of the dashboard: who may see what is enforced on the server and by the services, not by the page. It is what lets the next step close the audit and revocation reads that are still open to anyone today. The founder also added a later step to the plan: buttons on the dashboard to cut off an agent, give or remove a tool, and register an agent with a one-time setup code, usable only by groups with permission (others see the button greyed with the reason).

---

## 2026-11-29 — The vault now counts forged passes, and says how fresh its cut-off list is

**Commit:** on branch `feat/vault-forged-count` (Phase 8b, step 8a), pushed 2026-11-29 as a pull request.

**What shipped:** two new things the dashboard can ask the vault (the part of Custos that holds tool passwords and hands out short-lived passes). First, how many forged or broken passes it turned away in the last hour. Second, when it last confirmed its list of cut-off agents, and whether that list is now too old to trust.

**How it works, in plain words:** when someone presents a fake pass, a copied one, or the same request twice, the vault refuses it. Those refusals are deliberately kept out of the audit record, so a stranger cannot fill the evidence log with junk. Instead, the vault keeps a simple tally in memory: one box per minute for the last hour, each with a number in it. It names nobody (a fake pass proves nobody's identity) and starts again at zero when the vault restarts; the answer says when it started counting, so the dashboard can say "since the vault started at 14:01". Refusals that already are in the audit record (not given this tool, cut off) are not counted again, and real faults (a Custos service that cannot be reached) are not counted here because they already show red. Both answers need a key: the tally needs the same permission as reading the audit record, and the list's freshness needs the permission to read cut-offs, so a group can be given one without the other.

**Why it matters:** this was the one thing the agreed dashboard journey needed from the vault that did not exist. With it, the dashboard can show forged passes in grey without putting them in the evidence, and turn red when cut-offs might not be reaching the vault. Next is the dashboard's own server.

---

## 2026-11-27 — The dashboard's journey is agreed, step by step

**Commit:** on branch `docs/dashboard-journey`, pushed 2026-11-27 as a pull request (documents only).

**What changed:** before building the dashboard's server, the founder clicked through a sketch of every step a newcomer takes on the dashboard: ten steps on the normal path, from opening it to proving a cut-off, and ten for when something goes wrong (a service down, a changed record, a sign-in that ran out, and so on). Each step now says what the person does, what the screen says, and what the server behind it must supply. That last part is the to-do list for the next build step.

**Decisions the founder made:** an agent cut off in the last day is named in the top line, so a newcomer can say which agent was cut off within five seconds. Forged access passes are counted by the vault in its memory over the last hour and shown in grey (they are kept out of the evidence log so nobody can flood it). Clicking a refusal jumps to its proof. And the dashboard stays look-only: agents are registered in the terminal or by the customer's own code, so an agent's secret key is never handled by a web page.

**Why it matters:** the server is now built to a journey the founder has already walked through, instead of the journey being fitted to whatever the server happens to provide. It also settles what Phase 8b's test with strangers will check on the dashboard.

---

## 2026-11-25 — The dashboard's three screens can now be worked out, and tested against a real record

**Commits:** on branch `feat/dashboard-views` (Phase 8b, step 7), pushed 2026-11-25 as **pull request #161**.

**What shipped:** the logic behind the dashboard's three screens ("Is anything wrong right now?", "Who may do what, and for whom?", "What happened, and can I prove it?"), without the page itself. Given what the services answer, it works out every sentence and every colour the page will show: "All clear", "billing-bot cut off 5 min ago by alice@company.com", "Refused in the last hour: 2 (normal, Custos doing its job)", "alice@company.com → billing-bot → helper-bot", "✓ Verified" or "✗ Tampered: entry #4 does not match its seal".

**How it works, in plain words:** the dashboard checks the audit record with exactly the same code `custos audit-log` uses, now shared in one place, so the two can never disagree. To test it, we made four real, sealed audit records with throwaway test keys and a fixed clock: a clean one, one where an entry was changed afterwards, one where the newest entries were deleted, and one where an agent passed work to another. Every screen is checked against all four. Only real problems turn red (a service down, out-of-date revocation information, a record that does not check out). A refusal or a cut-off is the product working, so it stays grey. A name like `<script>` is always shown as text, never run. If a service can't be read, the screen says so; it never shows "nothing" in place of "couldn't check". Someone with no agents yet gets a four-step start screen instead of empty tables.

**What is left:** the dashboard's back end, then the page and its look (the founder is asked about the look first). One gap found: some kinds of refusal, such as a forged pass, are never written to the audit record, so the screen can't count them yet. That needs a decision.

**Why it matters:** this is the part of the dashboard that has to be right, because it decides whether someone glancing at the screen sees a real problem or a false alarm. It is now built and tested before any pixels are drawn.

---

## 2026-11-25 — The documentation website shows only what Custos is and how to run it

**Commit:** on branch `docs/trim-site`, pushed 2026-11-25 as **pull request #160**.

**What changed (founder's decision):** the docs site no longer explains how Custos is built inside. The eleven "Concepts" pages (the architecture and how each part works) and the Security section (the threat model and the known gaps) are gone from the site, and it no longer links to the internal design decisions or the build plan. What stays: what Custos is, how to install and run it, the walkthrough, the optional setups (company sign-in, certificates, federation, AWS keys, container images), troubleshooting, and the full reference for the commands, the developer library and the services. Security problems are still reported through `SECURITY.md`.

**Why it matters:** the site is about to go public. Readers get what they need to use Custos, without the internal reasoning that is meant for the team. Everything removed is still in the repository's history and can come back after the dashboard is live.

---

## 2026-11-23 — Signing in to the dashboard with the company login is built

**Commits:** `4a8db57`, `265b728`, `2f27217` and the docs commits on branch `feat/dashboard-sign-in` (Phase 8b, step 6). Pushed 2026-11-23 as **pull request #152**. The container-image checks (all 7) passed on the founder's machine before the push.

**What shipped:** the identity service can now sign a person in for the dashboard through the company login (Keycloak locally, with test users `alice` and `bob`). `pnpm dev` now starts that company login together with the databases, so a newcomer still needs one command before `pnpm demo`; the demo sets the sign-in up and tells you to run `pnpm dev` if the company login isn't there. The container-image version of the stack runs its own company login too.

**How it works, in plain words:** three locks, one after the other. First, after signing in, the person is sent back only to an address written on an approved list, matched letter for letter, so nobody can trick Custos into sending a signed-in person to a lookalike site. Second, the dashboard doesn't receive the key directly: it gets a one-time code that works once and expires after a minute, and swaps it for the key. Third, the key handed to the dashboard can only read. Even when an administrator signs in, the dashboard's key can't register, grant or revoke anything, so a stolen dashboard session can look but never change anything. Tests prove each lock, including that a dashboard key is refused by every "change" route.

**What is left:** the dashboard's own sign-in pages, which are the next step. Until then, a dashboard sign-in in the demo ends on a "not found" page. The container-image checks are run by the lead before the pull request.

**Why it matters:** the dashboard is the next big piece of the usability phase, and the rule is that it must be secure from day one. This is the part that makes that true.

---

## 2026-11-23 — The guides now show `custos status`

**Commit:** on branch `docs/status-walkthrough`, pushed 2026-11-23 as **pull request #151**.

**What changed:** the step-by-step walkthrough on the documentation site gains a ninth step, "Check one agent", with the real output of `custos status`. The `revoke` step now shows the line the command really prints (it suggests `custos status` to confirm the cut-off). The README's quick tour ends with `custos status`. A troubleshooting row about `custos help` not working is gone, because that bug is fixed.

**Why it matters:** someone following the guide now sees the one command that answers "who is this agent, what may it do, is it cut off, and what has it done?", which is the question the usability phase is built around.

---

## 2026-11-21 — `custos status`: one command to check one agent

**Commits:** on branch `feat/custos-status` (Phase 8b, step 5b), pushed 2026-11-21 as **pull request #150**.

**What shipped:** a new command, `custos status <agent id>`. In one answer it tells an operator the agent's name and who registered it, which tools it may use and who allowed each, whether it has been cut off (when, by whom and why), and the last five things it did, each allowed or refused. It is the "check one agent" step in the walk-through (user-journey moment 7), and `custos revoke` now ends by suggesting it. Two smaller fixes: `custos` on its own now lists this as step 8, and `custos help <command>` works. The walk-through and the error messages told people to run it, but it used to fail.

**How it works, in plain words:** the command asks the four Custos services, each with the operator's own key: identity ("who is this?"), the vault ("what may it use?"), the revocation service ("is it cut off?") and the audit log ("what did it do?"). The audit answer gets the same tamper check as `custos audit-log`, so the "recent actions" are proven, not just reported. If one service cannot be asked, or refuses because the key lacks the right read permission, that line says "could not check" and names the service and the permission the key needs. It never quietly says "no tools" or "not cut off" when it simply does not know. If the audit log has been tampered with, the command raises an alarm and shows none of it. Anything a service sends back is printed only if it is plain text, so a bad name cannot mess up the operator's terminal.

**Why it matters:** an operator can now answer "is this agent safe, and what has it been doing?" with one command instead of three tools and a README. It is the CLI half of what the dashboard will show, and the next step, the dashboard, reads the same information in the same way.

---

## 2026-11-18 — Custos gets a documentation website

**Commits:** `159ec6e` (the site package, its tooling and ADR 0023), `15889c0` (the pages), plus this log entry, on branch `docs/site`, pushed 2026-11-18 as **pull request #149**.

**What shipped:** a proper documentation website, in the style of the LangChain and LangGraph docs, built from the repository with one command (`pnpm docs:dev` to read it on your own machine, `pnpm docs:build` to produce the finished site). It has a left-hand menu, a search box, and five kinds of page: an introduction, a "get started" walkthrough (install, run, take one agent from registration to revocation, then the same from code), one page per idea (identity, the vault, revocation, the audit log, delegation, federation and so on), step-by-step guides for the optional set-ups, and a complete reference for every command, every web address the services answer, and every setting.

**How it works, in plain words:** the pages are ordinary text files kept next to the code, turned into a website by a free tool called VitePress. Search runs inside the reader's browser, so nothing is sent to an outside search company, and the tool collects no usage data. One page, the list of every "refused" message Custos can show, is written automatically from the same list the `custos` command uses, so the two can never disagree. I chose VitePress after installing four candidates and checking each for known security problems; the reasons are recorded in ADR 0023.

**What it says honestly:** the introduction lists the six questions Custos answers and says plainly that one of them (filtering or masking the data a tool sends back) is not built. A "what's real and what's planned" section and a "not yet production-hardened" page list the gaps.

**Why it matters:** a developer, investor's technical adviser or design partner can now understand and try Custos without reading a 500-line README or the source. It is not on the internet yet: putting it online (and where) is your decision.

---

## 2026-11-18 — Four "read" permissions, and two new ways to ask Custos what it knows

**Commits:** on branch `feat/read-scopes` (Phase 8b, step 5a). Pushed 2026-11-18 as **pull request #148**.

**What shipped:** four new permissions an operator's key can carry: read the audit log, read the revocation list, read who may use which tool, and read the list of agents. Two new questions Custos can now answer: "which agents exist, what are they called, and who registered them?" (from the identity service) and "which agent may use which tool, and who allowed it?" (from the vault, the part of Custos that keeps tool passwords). Both answers are locked from the first day: without a key that carries the matching read permission, Custos says only "unauthorized".

**How it works, in plain words:** think of the permissions as separate keys on a key ring. Until now an operator's ring had keys to _change_ things (register an agent, grant a tool, cut an agent off). It now also has keys to _look_. A company can hand an auditor a ring with only the "read the audit log" key, so the auditor can check the record but change nothing. The identity service now also writes down who registered each agent, the same way the vault already records who granted each tool. Agents registered before today show that as unknown. The "who may use which tool" answer never includes a tool's password, and a test proves it. Long lists come back a page at a time, so a large company's list cannot overload anything.

**What did not change yet, on purpose:** the audit log and the revocation list can still be read without a key today, as they could before. The order agreed in the design (ADR 0022) is: first every program that reads them learns to send a key (done here: `custos audit-log` and the audit checker now send one), then the doors are locked, in the same change that moves the dashboard behind sign-in. Locking first would have broken the demo and the dashboard in between. Local setups whose keys were made before these permissions existed get new keys automatically the next time the container stack starts.

**Why it matters:** this is the groundwork for `custos status` (next step) and for the dashboard's "who can do what" view. Both need to read this information, and now they can do it with a key that can look but not touch.

---

## 2026-11-18 — The README is short enough to hand to an outsider

**Commits:** `d4ae863`, `acf029c` on branch `docs/readme-outsider`, pushed 2026-11-18 as **pull request #142**.

**What shipped:** the front page of the repository (`README.md`) went from 544 lines to 124. In about two minutes it now tells someone new what Custos is, why it exists, which of its six checks are built (and that data filtering is not), how to run the demo, and where everything lives. Nothing was thrown away. The step-by-step setup moved to `docs/getting-started.md`, the optional extras (company sign-in, certificates between services, cross-company federation, AWS keys) to `docs/optional-setups.md`, and the fixes for common problems to `docs/troubleshooting.md`.

**How it works, in plain words:** the README is now the brochure and the new files are the manual. The brief for the outside tester (`docs/readme-test.md`) points at the manual. While moving the text, a few expected outputs that had drifted from what the tool really prints were corrected.

**Why it matters:** the repository is public and the README is what an investor's technical advisor, a tester or a contributor reads first. It can be shared as it is. Still open: the Phase 5 check says the tester uses "only the README", and they now also need `docs/getting-started.md`, which is your call.

---

## 2026-11-18 — A new warning about a lint tool is set aside, on the record, until it is fixed

**Commit:** on branch `ci/ignore-picomatch-redos`, pushed 2026-11-18 as **pull request #143**.

**What happened:** on 2026-11-17 a weakness was published in `picomatch`, a small library that matches file names. The automatic security check (`pnpm audit`) started failing on every pull request, including ones that had nothing to do with it. No fixed version exists yet.

**What I did, in plain words:** `picomatch` is only used by the tools that check and test the code on a developer's machine and in CI. It is not in any part of Custos that runs for a customer (no service, container image or SDK). The weakness needs an attacker to supply the file-name patterns, and here the patterns are the project's own. So I told the security check to skip this one warning, wrote down why in `docs/state.md`, and noted that the exception comes out as soon as a fix ships. Every other warning still fails the check.

**Why it matters:** pull requests can merge again without anyone getting used to ignoring a red check. The exception is deliberate, narrow and has an exit.

---

## 2026-11-16 — Agents can be given a name when they are registered

**Commit:** `b07a875` on branch `feat/agent-names` (Phase 8b, step 4), pushed 2026-11-18 as **pull request #141**.

**What shipped:** `custos register --name billing-bot` now answers "Registered billing-bot (id 3f2b…)." instead of only a long id. The name is kept by the identity service, the part of Custos that issues each agent its identity.

**How it works, in plain words:** a name is a label, not an identity. Two agents may share a name, so every command that acts on an agent (grant, revoke, audit) still takes its exact id. That way a typo or a reused name can never cut off the wrong agent. Names are kept short and plain: letters, digits, spaces, dots, dashes and underscores. A name that tries to sneak in hidden terminal characters is refused before anything is created. The name is also kept out of the agent's signed credential and out of the tamper-evident audit log, so adding names changed neither format.

**Why it matters:** this is the first piece of "show people and agents by name" from the usability phase. The dashboard and `custos status` will show these names. The list of agents with their names (`GET /agents`) is held back to the next step, because it must ship already locked behind a permission. Shipping it open, even briefly, would undo what this phase is closing.

---

## 2026-11-16 — The waiting dependency updates are cleared, and two of them were not safe to merge as they came

**Commits and pull requests:** all branched from `main` on 2026-11-16, and all four are now merged: **#136** (Envoy and Keycloak images), **#137** (the web framework, Fastify), **#138** (the test tool, Vitest) and **#139** (a build-pipeline step). They replace Dependabot's proposals #113, #128, #129, #130 and #131. One Dependabot proposal, **#115** (a newer build of the Keycloak image), is still open. You said to fix it later; the steps are in `docs/state.md`.

**What this is, in plain words:** Dependabot is a robot that proposes small version upgrades of the software Custos is built on. Six of its proposals had been waiting. Updates matter for a security product, because old versions collect known weaknesses, but each one can also break something, so each one has to be tried before it is accepted.

**What I found, and why I did not simply accept them:**

- **Two image upgrades only looked checked.** The robot changed one file, but Custos names its helper programs (the Envoy proxy and the Keycloak company-login stand-in) in three places. The tests use two of them, so the robot's "all green" never started the new versions at all. I changed all three together and ran the real new versions: the proxy tests (22) and the company-login test (3) pass. Merged (#136).
- **The Fastify upgrade broke the build.** The new version is stricter about the type of one function in the shared sign-in and permission check that guards every operator action. I changed only that function's declared type, not what it does, and the check's tests for a missing, wrong, expired or under-permissioned key still pass. Merged (#137); it was left for review because it touches the guard.
- **The two Vitest proposals had to move together.** One is the test tool and the other its coverage meter, and they must be the same version. The robot made two separate proposals that would also have clashed with each other, so I made one. All tests and the coverage minimums pass (#138).
- **The pipeline-step upgrade (#129)** was fine, but the robot never refreshed it after later changes, so its green marks were out of date. I made the identical change myself so the pipeline runs with the new version before it is accepted (#139). I checked that the exact version it names is the real one.

**One thing you should know:** `CLAUDE.md` says `main` requires reviews and passing checks, but GitHub reports that `main` has no protection set up. Nothing stops a merge except us. It is written in `docs/state.md`; turning protection on is a setting in the repository on GitHub.

**Why it matters:** the project is current on its dependencies, and the check that would have let two unchecked upgrades through is written down for the next person.

---

## 2026-11-16 — The four command-line simplifications you approved are built

**Commit:** on branch `feat/cli-arguments`, pushed 2026-11-16 as **pull request #135** (Phase 8b, step 3b). Pull request #134 (refusals in plain words) was merged the same day.

**What changed, in plain words:** the main path through Custos now needs no file names and no flags. Before and after:

| Step        | Before                                                   | Now                                          |
| ----------- | -------------------------------------------------------- | -------------------------------------------- |
| Register    | `custos register --out agent.json`                       | `custos register`                            |
| Give a tool | `custos grant mock-database --credential agent.json`     | `custos grant mock-database --to <agent id>` |
| Use it      | `custos use mock-database query --credential agent.json` | `custos use mock-database query`             |
| Cut off     | `custos deprovision <id>`                                | `custos revoke <id>`                         |

**The four changes:**

1. **Grant by agent id.** The operator used to need a copy of the agent's credential file just to give it a tool. Now they name the agent by its id.
2. **Id or full address, everywhere.** Every command that names an agent accepts either its short id or its full address (its DID). An agent's name is never accepted, because two agents can share a name and a typo could cut off the wrong one.
3. **No flags for `use`.** `register` saves the agent's two files (`agent.json` and `agent.key`) and `use` finds them by itself. `register` refuses to overwrite either file, so an existing agent can't be wiped by accident.
4. **The demo tells you how to start.** When `pnpm demo` starts, it prints the one line that makes the `custos` command work, then says to type `custos`, which lists the steps. It no longer sends you to the README.

**Also in this step:**

- Successful commands answer in a sentence and end with what to do next, for example: "Registered agent 3f2b…. Next: custos grant <tool> --to 3f2b…". Scripts that want the old machine-readable output add `--json`.
- When the audit record fails its check, the command now says which of three things happened: **Tampered** (entries were changed, removed or rewritten, with the entry number), **Cannot check** (a service did not answer; nothing is known to be wrong), or **Needs a person** (a new seal key to compare). Before, it printed a bare code for all three, so an outage and a tampered record looked alike. The dashboard's Proof screen will use the same three.
- The command's own mistakes (not signed in, a missing file) also end with a `Next:` line.

**One deliberate safety choice:** `grant` has no default agent. You must say which agent gets the tool. Otherwise an operator sitting in a folder with some agent's files could give a tool to the wrong agent without noticing.

**Why it matters:** this is most of the command-line half of "a stranger can run Custos without the README". Moments 1 to 5 and 7 of the user journey now work as written, apart from names.

**What is not done yet:** agents still show as ids, not names (the next step adds `register --name`), `custos status` does not exist yet, and the audit record still prints as raw data when it passes; its plain sentences come with the dashboard's Proof screen so both use the same wording.

---

## 2026-11-16 — When Custos says "no", it now says why and what to do next

**Commit:** on branch `feat/cli-wording`, pushed 2026-11-16 as **pull request #134** (Phase 8b, step 3a). Pull request #133 (the list of refusal reasons) was merged the same day.

**What changed, in plain words:** until now a refused command printed a bare code, for example `denied: POLICY_DENIED`. It now prints three lines:

```
Refused: This agent has not been given this tool.
Next: To allow it, an operator runs: custos grant mock-database --credential <agent's credential file>
Code: POLICY_DENIED
```

The first line says what happened, the second says what to run, and the third keeps the code for scripts and for searching. The words come from the one list built in the previous step, so the command line and the future dashboard will always say the same thing.

**Refused versus Problem:** a normal refusal starts with "Refused", because that is Custos doing its job. Something actually wrong starts with "Problem". This is the command-line version of grey and red on the dashboard.

**The outage label you chose (option A):** if the vault cannot reach the identity service, it used to say the agent's pass was not valid. It now says "Problem: the vault could not fetch a Custos service's public key… The agent is not at fault", and tells you to check the services. The agent is still refused either way; only the explanation changed. If the `custos` command cannot reach a service at all, it says so in the same way, where before it printed a raw network error.

**Smaller things:**

- `custos revoke` is the new name for cutting an agent off. The old name, `deprovision`, still works.
- Typing `custos` on its own lists the steps in order: sign in, register, give a tool, use it, pass work on, cut off, check the record.
- A hostile or broken service cannot use its error text to write control characters to your terminal; only plain codes are printed.

**Why it matters:** this is the first change a new operator will actually see. Phase 8b is finished only when a stranger can run Custos without the README, and a bare code was the first place they would have stopped.

**What is not done yet (step 3b, next):** the four simplifications you approved on 15 November (grant by agent id, id or DID everywhere, no flags for `use`, the demo printing its setup line), sentences in place of JSON for successful commands, and plain words for `custos audit-log` failures.

**Dashboard, decided this week:** it will match the landing page's look, "recent" means one hour for refusals and 24 hours for cut-offs, and a person with no agents gets a welcome screen with the four steps. The first clickable preview was rejected as too AI-looking, so the look will be redone when the page is built. An assistant that registers an agent from a plain-language description is approved as an idea for after this phase.

---

## 2026-11-13 — Every reason Custos can say "no" is now in one list, in plain words

**Commit:** on branch `feat/refusal-catalogue`, pushed 2026-11-13 as **pull request #133** (Phase 8b, step 2).

**What changed, in plain words:** when Custos refuses something, it answers with a short code such as `POLICY_DENIED`. Until now those codes were scattered across the services, and nothing explained them. They are now collected in one list. Each entry says three things: what the refusal means in ordinary words, what to do next (usually the exact command), and whether it is Custos doing its job (grey) or a real problem (red).

**Examples:**

- "This agent has not been given this tool." Next: an operator grants it. Grey.
- "This exact request was already used once." Next: run the command again. Grey, as you decided for forged or broken passes.
- "The vault's list of cut-off agents is out of date, so it is refusing every call until it catches up." Next: check the revocation service. Red.

**The safety net:** if a developer adds a new refusal code to the vault, the identity service or the revocation service and forgets to add it to the list, the project no longer builds. I proved this by deleting two entries on purpose and watching the build fail.

**What it does not do yet:** nothing on screen has changed. The CLI still prints the bare code. The next step makes the CLI print these explanations, and the dashboard will use the same list to decide grey or red.

**One thing found on the way:** if the identity service is down, the vault currently reports it as "bad credential". That is a service problem dressed as a normal refusal. It is written down as a known issue to fix in the next step.

---

## 2026-11-13 — The plan for making Custos easy to operate, with a secure dashboard (Phase 8b design)

**Commits:** `b68ad8b`, `b2d1439` (the design, ADR 0022), plus the user-journey plan, on branch `feat/usability`. Pushed 2026-11-13 as **pull request #132**. No code yet: this pull request is the plan.

**What was decided, in plain words:**

- **Agents get names.** You name an agent when you register it ("billing-bot"), and the dashboard and CLI show that name instead of a long code. Names are only shown on screen. Commands still take the agent's id, so two agents with the same name can never get the wrong one cut off.
- **Refusals stop looking like alarms.** Custos refusing an agent is the product doing its job, so it shows in grey and is counted. That includes forged or broken passes, as you decided. Red is kept for real problems: a service down, out-of-date revocation information, or a tampered audit log.
- **Every refusal explains itself.** All the reasons Custos can refuse something go into one list, each with plain words and the command that fixes it.
- **The dashboard is secure.** You sign in with your company login, the same one `custos login` uses. The dashboard can only ever read, even for an admin, so someone who broke into it could look but not change anything. Each person sees what their group is allowed to see. Until you sign in it shows nothing.
- **The back door closes.** The audit trail and the list of cut-off agents stop being readable by anyone who can reach them. That was left open on 2026-10-02 until the dashboard had sign-in.
- **A simple path for a newcomer.** `docs/user-journey.md` sets out eight moments, from typing `custos` to proving what happened. Every screen ends with the next command to run. It also lists today's rough edges and what removes each one. Four of those changes need your OK.

**Why it matters:** Phase 8b is passed only when someone who has never seen Custos can, without the README, see what is wrong, cut an agent off, and prove it. This is the plan for getting there. It also closes the last place where Custos's own records were open to anyone, which matters for customers working to DPDP-style audit rules.

---

## 2026-11-09 — The release robot is switched off until there is something to release

**Commit:** on branch `chore/remove-changesets`, pushed 2026-11-09 as its own pull request.

**What happened:** with the upload fixed, the release robot got one step further, then hit a GitHub rule. Robots may not open pull requests in this repository. GitHub controls this with one switch that also lets robots _approve_ pull requests. Turning it on would let an automated job sign off a change that no person has read, which a security product should not allow.

**Your decision:** remove the release-notes tool (Changesets) until Custos actually publishes a package. Today it only changed version numbers that nobody uses.

**What changed:**

- The tool, its folder and its command are gone. The release job now only builds Custos and records its software parts list (the SBOM). It can no longer change the repository at all.
- **A side benefit.** The tool was the last thing bringing in a library (`braces`) with a known security flaw that has no fix. That library is now gone from the project, so the security check runs with no exceptions at all.

**Why it matters:** every change still needs your review before it reaches main, and there is one fewer piece of machinery to maintain. When we start publishing, a new decision record will choose a release method that does not need that switch (ADR 0021).

---

## 2026-11-09 — A fix for the release robot

**Commit:** on branch `fix/release-skip-hooks`, pushed 2026-11-09 as its own pull request.

**What happened:** the Phase 8 merge carried the project's first "release note" file (a changeset). On every merge to main, a release robot gathers these notes into a version-number update and opens a pull request for it. It had never had a note to work with before, so its handover step had never run, and it failed on that first run. To hand over the update it uploads a branch, and uploading runs the safety check we use on our own computers: all tests before any upload. The robot's machine has no database, so the database tests failed and the upload was refused. Nothing was published (every package is private), and Custos itself was not affected.

**The fix:** the robot skips that local safety check. It loses nothing, because the same tests already run on every pull request before anything can merge.

---

## 2026-11-09 — Agents can hand work to other agents, and the audit log proves who authorised it (Phase 8, delegation provenance)

**Commits:** `15d41e3`, `fbd76fb` (the design and your decisions), `bed6d60` (the code and tests), `a3b59a1` (docs). Pushed 2026-11-09 as **pull request #122**; all seven automatic checks green (including the container checks), merged to the main branch the same day as `28f4cde`. **Phase 8 is closed.**

**What changed, in plain words:**

- **An agent can pass on part of what it may do.** Say an operator lets agent A query the customer database. A can now give helper agent B permission to run _queries only_, by signing a short permission note with its own key. Nothing is sent to Custos when A does this; Custos first sees the note when B uses it. B needs no permission of its own.
- **The note can only shrink permission, never grow it.** B cannot use it for another tool, another action, or for longer than A allowed. If B passes it on to C, C gets the same or less. Each note is chained to the one before it, so notes cannot be cut out, swapped or reused by someone else, and the chain is checked entirely on the vault's own machine, with no network call.
- **Firing anyone in the chain cuts off everyone below them.** Revoke A, and B is refused at its very next request, within the same one second as before. Revoking B leaves A working.
- **The audit log proves who authorised what.** When B gets access through A, the log records the full proof once: the signed notes, each agent's identity card, and which operator granted the tool in the first place. Every action B then takes is logged with the chain of names and a pointer back to that proof. `custos audit-log` re-checks every signature on its own and prints the chain as _operator → A → B_. A faked or broken chain fails the whole check, just as an edited log entry does. You chose this "record the proof once" design today, over copying it into every entry.
- **Clearer refusals.** The command line now says why something was refused, for example `denied: DELEGATION_DENIED (NOT_COVERED)`, instead of only the code. That is a first small piece of the usability phase.

**How we know it works:** a test runs the whole story on the real services: an operator grants A, A hands B a query, B queries the database, the audit log is pulled and every signature is checked independently, B is refused when it asks for more, and after A is revoked, a pass B already holds is refused in under a second. Dozens of further tests try forged, unsigned, expired, widened, spliced and oversized chains, and each is refused. Each important check was also switched off on purpose to make sure a test notices; every one was caught.

**Why it matters:** this is what the Indian data-protection law (DPDP) needs from AI agents and what nobody has a settled answer for: proof of which agent acted, under whose authority, through which other agents. Custos can now show that chain to an auditor in a form they can check themselves, instead of asking them to trust our word.

**Limits, stated plainly:**

- **Lost reports can't be repaired.** The proof is recorded once, when B is given access. If that one record were lost (for example, the audit service down at that exact moment), the audit check would flag every action B took with that pass, with no way to repair it.
- **Delegation across companies** is not in this phase.

---

## 2026-10-30 — Custos now ships as ready-to-run containers (Phase 7, packaging)

**Commits:** `63ae3e7`, `24e6d58` (the plan and ADR 0018), `c08c79b` (the containers and checks), `7f6cb3e` (docs), `5671e5b` (a Linux fix). Pushed 2026-10-30 as **pull request #118**, all automatic checks green, merged to the main branch the same day. **Phase 7 is closed.**

**The plan first.** Your 28 October decision on what comes after the audit work is now written into the build plan as five phases, each with a finish line a machine can check: 7 packaging, 8 delegation provenance (who authorised which agent, through which other agents), 9 the sidecar, 10 the kernel-level guard (eBPF), 11 Kubernetes. ADR 0018 records the order and why. You decided today that the containers are built and tested by our automatic checks only, and not published publicly until launch.

**What changed, in plain words:**

- **Custos comes in sealed boxes.** Each of the four services, the dashboard, and a toolbox (the setup steps, the admin command and the `custos` command) is now a container image: a sealed box with exactly the code it needs and nothing else. Until now Custos only ran from its source code on a developer's machine with the right version of Node installed. Now anyone with Docker can run `pnpm images:build` then `pnpm images:up` and get the whole system running; pnpm only launches the scripts, the services themselves need nothing installed on the machine.
- **No secrets inside the boxes.** The signing seeds and keys are made fresh on each machine and handed to the boxes only when they start. A box started without its key refuses to run rather than running unprotected.
- **Nothing runs as the administrator** inside any box, so a break-in through one service gets an ordinary user, not full control.
- **Every box is built from one exact, fingerprinted starting image**, so nobody can change what we ship by changing the image we build on.

**How we know it works:** a set of seven automatic checks runs the full story against the boxes alone: register an agent, it is refused before being granted a tool, allowed after, refused on a tool it was not granted, revoked, then refused. The checks also prove that no secret is in any box, that every box runs as an ordinary user, that each service refuses to start without its key, that the starting images are fingerprinted, and that no source code from the machine is plugged into any box. Each security check was also fed a deliberately bad box (one with a planted key, one running as administrator, one that starts without its key) to prove the check catches it. All seven passed on this computer and on GitHub's Linux machines, which now run them on every change. The first GitHub run caught one real problem this computer could not: the check scripts had been saved from Windows without permission to run on Linux. Fixed the same day.

**Why it matters:** this is the step from "runs on the founder's laptop" to "runs anywhere". It makes the outside tester check from Phase 5 easier (they need Docker, not a developer setup), and it is the base the sidecar and Kubernetes phases build on.

**Limits, stated plainly:** the boxes are tested on one machine at a time; running the services spread across several machines needs real hostnames and comes with the Kubernetes phase. The boxes are not published anywhere yet, by your decision.

---

## 2026-10-28 — Seal copies in Amazon's write-once storage (part 2b), built; real-AWS check still to run

**Commits:** `b172561` (the S3 store), plus documentation, on branch `feat/audit-seal-s3`. Pushed 2026-10-28 as **pull request #117**, merged 2026-10-29. Part 2a (pull request #112) was merged today.

**Also found today:** this computer handed out "random" network ports from the low range our tests use, instead of Windows' usual high range. That was behind months of on-and-off test failures after Docker restarts. You reset it to the Windows default.

**What changed, in plain words:**

- **The second stamp book can now be a vault nobody can empty.** The seal copies can go to an Amazon S3 storage bucket with "Object Lock" switched on in its strictest mode. Once a seal is written there, nobody can delete or change it until the lock runs out (one year in production, matching the Indian data-protection law's one-year record keeping). That includes the audit service, whoever administers the bucket, and even the owner of the AWS account. Until now, whoever ran the separate seal server could still quietly delete copies.
- **A loophole found before it shipped.** Amazon lets an administrator "delete" a locked file in a soft way: the file stays, but a "deleted" label hides it from ordinary lists, and a new file can then be put under the same name. A checker that read only the ordinary list would miss the original and see the fake. Ours reads every stored version, so a hidden seal is still checked, and a swapped-in fake shows up beside the original as a rewrite.
- **The audit service refuses to start on an unsafe bucket.** If the bucket is not locked in the strict mode, the service stops at start-up with a clear message instead of quietly copying into storage that could be emptied.

**How we know it works so far:** the automatic tests run against a stand-in that behaves like a locked Amazon bucket, including the soft-delete trick. They show that a deleted newest part of the log is still caught, and that a rewritten log with its seal swapped in is caught. We also broke the code on purpose in five ways (for example, reading only the newest version), and the tests caught each one.

**Not proven yet, by your decision:** that real Amazon S3 behaves as the stand-in does. You chose to keep using the separate Postgres seal server until launch and run the real-AWS check then; switching over is a configuration change plus that check.

**What comes next (your decision, 28 Oct):** first, packaging Custos into containers that run anywhere. Then delegation provenance: proving the whole chain of who authorised which agent, through which other agents, to touch which data, the gap no competitor has closed and what India's data-protection law will ask for. The sidecar and the kernel-level guard (eBPF) follow.

_Why it matters:_ this is the last step that makes the audit trail evidence even against the people who run the system, which is what a regulator or a customer's auditor needs.

## 2026-10-27 — Seals copied to a separate server, and a key-change bug fixed

**Commits:** `45ded6c` (the separate seal server), `fa7f1cd` (key changes, and the bug fix), `449cb14` (fixes from the final review), plus documentation. Pushed 2026-10-28 as **pull request #112**, merged the same day. Part 1 (pull request #111) was merged today.

**What changed, in plain words:**

- **A second, separate stamp book.** Every seal is now also copied to its own database server, which the audit service can only add to: it cannot change or delete anything there, and even the server's owner gets an error if they try. So someone who breaks into the main database and deletes the newest audit lines together with their seals is still caught: the copies say "there were 116 lines", and the log now has 113. You chose this as the step before Amazon's write-once storage.
- **A bug found while testing it, now fixed.** Every `pnpm demo` restart gives the audit service a new stamp. The checker refused anything stamped with an earlier one, so after a second demo run `custos audit-log` failed every time, on a log nobody had touched. This was already on the main version since part 1.
- **The fix (your choice: proper key rotation).** Each seal now says which stamp made it. The checker remembers every stamp it has trusted. When a new one appears, it stops and shows it, and you approve it once after checking it against the key the demo prints. Old seals are still checked against their old stamp, so a new stamp can't be used to wipe out history.

**How we know it works:** the automatic tests cover the copying, the seal server being down (nothing is blocked, and it catches up afterwards), and the checker failing safe while the server is unreachable. They also cover the deleted-newest-lines case, a forged seal under a new stamp, and every way the audit service might try to delete or change copies. Live today across two demo runs with the real seal server: the first run verified; after the restart the checker stopped with "key changed" and showed exactly the key the demo printed; once approved it verified; deleting the newest three lines and every seal from the main database was caught from the copies, and went unnoticed without them; after restoring, it verified again.

**What is still not covered:** the seal server's own administrator could delete copies. Amazon's write-once storage (part 2b) removes that, and needs your go-ahead for its live test. The very newest lines (up to about 10 seconds' worth) are not yet sealed at any given moment.

_Why it matters:_ the audit trail can now prove nobody quietly deleted its latest records, unless they also break into a second, separate server. And restarting the system no longer makes an honest log look broken.

## 2026-10-27 — The audit log becomes a sealed ledger (part 1 of 2)

**Commits:** `b0b31c3` (the ledger's rules), `4f9a6c9` (the audit service keeping it), `c1ad318` (the command-line check, the dashboard and the demos), plus documentation. Pushed on 27 October to branch `feat/audit-ledger`; pull request #111 is open, not yet merged. A later fix (`2b666be`) closed a timing gap a review found, where a busy but honest log could briefly look shortened. Pull request #110 (the Amazon-held revocation key) was merged on 25 October.

**What changed:** the audit log is what you would show a regulator: which agent did what, under whose authority, and whether it was allowed. Until now it was a pile of loose pages. Anyone with access to the database could change or remove a page, and the log would still look genuine, because it was only signed when someone read it, with a key that changed on every restart. Now it is a numbered ledger:

- **Each line carries a fingerprint of the line before it.** Changing, removing or reordering a line breaks every fingerprint after it.
- **Every 10 seconds the newest line is sealed** with the audit service's own key, which survives restarts and can live in Amazon's key store like the other keys. Writing a line never waits for Amazon, so agents are never slowed down.
- **Each line names the service that reported it**, taken from that service's verified login, not from what it claims.
- **`custos audit-log` checks the whole ledger** against the seal, and against the newest seal it saw last time (it keeps a copy on the checking computer). If lines it has already seen have been edited, removed or rewritten since, it says so and fails.
- **One agent's history can be checked on its own:** other agents' lines are shown only as fingerprints.

**How we know it works:** tests change a line, remove one from the middle, swap two, delete the newest lines together with their seal, and rebuild the whole log and seal it with the same key. Every one is caught. Fifty lines written at the same moment never split the ledger, and the database itself refuses a split. Live on the demo today: the check verified all 92 lines, each naming its reporter. Then I edited one line directly in the database, the check failed with "payload mismatch", and after I restored the line it passed again.

**What is not covered yet (part 2, your requirement):** someone with direct database access could still delete the very newest lines **and** their seals, and only an auditor who kept a later seal would notice. Part 2 closes this by also copying every seal to Amazon's write-once storage (S3 Object Lock), which nobody can delete for a year. Its live test needs your go-ahead, because a locked test bucket can't be removed early.

_Why it matters:_ under India's DPDP Act, a trustworthy audit trail is the evidence that matters. Custos can now show that nobody has quietly edited the history, which is a stronger claim than "we have logs".

## 2026-10-25 — The "revoke" key can now live in Amazon's locked key store

**Commits:** `a8fb0f5` (moving the key-store code into its own shared piece), `80ab292` (the revocation service and the publisher using it), `1c1802c` (documentation), `c002590` (a fix found in review: firing an agent during an Amazon outage is now always written down). Pushed on 25 October to branch `feat/revocation-signing-kms`; pull request #110 is open, not yet merged. (Pull request #108 from the entry below has since been merged into the main version.)

**What changed:** Custos has one especially powerful key: the one that signs the list of "fired" agents. It is used by our revocation service and by the publisher, the tool a security person runs to fire an agent even when the rest of the system is switched off. Until now that key could only be a secret text value copied onto each machine, and anyone who could read that machine could have signed a fake list that quietly "un-fires" an agent. Both can now use a key held inside Amazon's key service (AWS KMS) instead. There the key is created inside Amazon's hardware and can never be copied out. Custos only asks Amazon to sign, every use is logged, and access can be withdrawn with one click. The identity service already worked this way; now the revocation side does too. The old secret-value mode stays for demos and development, so `pnpm demo` is unchanged.

**One protection we added on the way (your decision):** the list of fired agents is public, and anyone can download it. If every download triggered a fresh signature from Amazon, someone could hammer that page until Amazon's signing allowance ran out, and real firings couldn't be signed. Now the service hands out the same signed copy for up to 5 seconds. A new firing still gets a fresh signature immediately, so nobody is ever let in late.

**How we know it works:** checked against real Amazon infrastructure today, with a temporary key that is now scheduled for deletion:

- The service started up with the Amazon key and published it as its identity.
- Its "fired" notices and fired list checked out against that key.
- The publisher, pointed at the same key, produced a list that a partner company's checker accepted.
- It refused to start with a wrong or missing key.

New automatic tests cover what happens when Amazon is slow or down:

- A firing stays recorded, including one made from the security laptop while Amazon is unreachable. A review caught that this case used to fail, and it was fixed before anything was shipped.
- The publisher writes nothing and simply tries again.
- A burst of downloads costs one signature, not one per download.

We deliberately broke the new checks four ways, and every break was caught.

**What's left for you:**

- Merge pull request #110 once its automatic checks pass.
- Remove the broad "manage any key" permission from the `custos-dev` Amazon user, unless more live tests are planned (it was needed to create today's test key).
- Update the Notion risk page.

_Why it matters:_ this was the stated blocker before the cross-company "fire an agent" feature could be used by a real customer. That key no longer has to sit on anyone's laptop.

## 2026-10-25 — Every request note now says exactly what it is for

**Commits:** `d7ea303` (the cross-company note), `689d6f2` (the vault note and the developer library), `ed99933` (docs). Pushed to branch `feat/foreign-proof-binds-action`; pull request #108 is open, not yet merged. This change also carries the documentation update from 22 October recording that Phase 6 is on the main branch.

**What changed:** an agent proves who it is with a short signed note. Two kinds of note ask for something: a call into a partner company, and a request to our own vault for a 60-second pass to a tool. Until now neither note said what it was for, so someone who intercepted one could have reused it once, within a few seconds, to ask for something different (a different action at the partner, or a pass to a different tool at the vault). Both notes now name the exact tool and action, and are refused for anything else. A refused note is not even counted as used, so the real agent's own request still goes through. The developer library signs this automatically, so nothing changes for someone using it.

**Your decisions (25 October):** fix the vault the same way (done here), and accept that the note does not cover the request's details (which customer record, for example), the same choice the industry standard makes.

**How we know it works:** new tests try another tool, another action, a capital letter, a trailing space, and an old-style note that names nothing, at both the partner and the vault; all are refused. The full two-company test also presents a note made for "write" as a "read" and confirms it is refused and kept out of the audit log. We deliberately broke the new check five ways and every break was caught.

**Still worth mentioning when showing the cross-company feature:** the request details are not covered (your accepted choice), the tool that fires agents from outside still uses a development key that must move to the cloud key service before real use, and the demo runs both companies on one computer.

_Why it matters:_ an intercepted note can no longer be turned into a different action or a pass to a different tool, anywhere in Custos.

## 2026-10-22 — Phase 6 is finished and on the main branch

**Commits:** pull requests #104, #105 and #106, all merged to the main branch on 22 October; this entry is a documentation update only.

**Where we are:** the cross-company milestone is done. Everything for it is now in the main version of the project: the checking at company B's door, the automated two-company test that switches company A off, and the one-command live demo with its dashboard panel. All automatic checks passed on every one of these.

**Can it be shown?** Yes. `pnpm demo:federation` plays the story on screen in about a minute: A's agents let in by B, A switched off, one agent fired from A's security laptop, and B refusing it within about a second while the other agent carries on.

**What is still open:** someone who has never seen the project still has to set it up from the README alone (Phase 5's check, waiting on a tester). Before company A's firing tool is used for real, its signing key has to move into the cloud key service. One small known gap in the cross-company checks is written down: an intercepted proof could be reused once, for a different action, within a few seconds.

_Why it matters:_ the "it's big" milestone is no longer a branch or a promise; it is the project's main version.

## 2026-10-22 — The cross-company story, live on the dashboard

**Commits:** `478ff8b` (the dashboard panel), `0092e86` (the one-command demo), `dbaa88a` (docs). Pull request #106, merged to the main branch on 22 October.

**What shipped:** the extra you approved. One command, `pnpm demo:federation`, starts company A's systems and company B's audit log and dashboard on this computer. Two of A's agents start calling B every few seconds, and the dashboard's new "Across organisations" panel lists each of B's decisions about them. The presenter presses Enter to switch company A off: the agents keep working. Enter again fires agent 1 from A's security operator's tool: B refuses it at once, the panel shows it in red with a pop-up, and agent 2 carries on. In the rehearsal runs B refused the fired agent about 0.7 to 0.8 seconds after the firing was published (B checks A's list once a second, on its own).

**How it works:** the panel only shows decisions made since the page was opened, so a rehearsal does not clutter the real demo. A's systems are pointed away from B's audit log, so B's log only holds B's own decisions, as it would between two real companies.

**Honest limit:** in this live demo A's database stays switched on, because B's audit log shares it on this one computer; the automated test from the previous entry is the proof with A's database off too. The panel was checked in a real (headless) Chrome during a full run: it appears under the counters, lists each decision, shows the fired agent in red with the pop-up, and the ordinary single-company dashboard still works with the panel hidden. Pressing Ctrl-C in a real terminal has not been tried by hand.

_Why it matters:_ this turns the "it's big" milestone into something you can show an investor on one screen in about a minute.

## 2026-10-22 — The headline demo works end to end, in a test: company A switched off, its agents still checked, and firing one still works

**Commits:** `a907db8` (a second test database for company A), `bb7c94a` (the two-company run), `745600b` (docs). Pull request #105, merged to the main branch on 22 October.

**What shipped:** the final step of the cross-company plan. One automated run plays out the whole story with two separate companies, each with its own database. Company A registers two agents, and company B lets them in. Then everything of A's is shut down: its services stop and its database refuses all connections. B still lets A's agents in, because it only needs A's signed identity cards and A's published "fired agents" list, which lives on an ordinary file host, not on A. A's security person then fires one agent from their own laptop. B refuses that agent about a fifth of a second later (measured 187 to 231 milliseconds over three runs; the test allows up to about two seconds). Next the file host disappears too. Once B's copy of the list is too old to trust, B refuses everyone from A, but still names the fired agent as fired. When a fresh list is published again, the other agent gets back in, and the fired one stays out.

**How we know it is real:** the run records every network request B makes, and every one went to the file host, none to A. B's own audit log holds a signed record of each decision, and the run checks those signatures. We also deliberately broke it three ways (skip the firing, never let time pass, point B at A instead of the file host), and each break made the run fail. It takes about four seconds and passed three times in a row.

**Honest limit:** both companies run on one computer and share one database server. "A switched off" here means A's programs are stopped and A's database refuses connections, not a second machine pulled from the wall. A two-machine run has not been done.

**Decided:** you accepted this one-machine run as finishing Phase 6 (22 October). The plan's wording is "machine A switched off", which this run approximates but does not literally do; a two-machine run stays optional for a later demo.

**Next:** the cross-company panel you approved for the dashboard, so the story can be shown live on screen rather than only in a test.

_Why it matters:_ this is the "it's big" milestone in the build plan: an agent trusted across two companies, and revocable, with the issuing company completely off.

## 2026-10-22 — The receiving company's door: checking another company's agent, with no phone call home

**Commits:** `44e4b34` (refusals now name the agent), `4e1c41e` (the door itself), `0700995` (docs). Pull request #104, merged to the main branch on 22 October.

**What shipped:** the piece that sits at company B's door and decides whether an agent from company A may come in. It checks the agent's signed identity card against the keys B wrote down in advance, checks the agent really holds its secret key, and checks A's published "fired agents" list. It makes no call to A's systems while deciding. A separate background helper keeps a verified copy of A's list up to date by fetching it from a fixed address B chose, never from an address an agent supplies.

**How it works:** every entry attempt ends in one of three answers. Refused as unrecognised (the same blunt answer for every kind of bad card, so an outsider cannot learn which companies B trusts or which check failed), refused because the agent was fired, or "try again shortly" if B's copy of A's list is missing or too old. The last one still refuses; it only says the refusal may be temporary. If B cannot confirm the list is recent, nobody from A gets in.

**Record keeping:** when an agent that proved who it is is let in, or turned away because it was fired or the list was stale, B writes a signed audit entry saying which agent, from which company, and why. Attempts by strangers with forged cards are only logged, not recorded as evidence, so nobody can flood the audit trail with junk.

**Checked:** 123 new tests, plus the core checker's tests. We deliberately broke the new code 18 ways (follow redirects, accept an oversized download, skip the signature check on the list, answer "revoked" with the wrong code, and so on) and 17 were caught immediately; the one that was not changes nothing observable. One change reached back into the earlier step: refusals made after the agent proved itself now carry the agent's identity, so the audit entry cannot be fooled by forged input.

**Not finished:** the next step is the full two-company run with company A switched off completely. A restart of B's door forgets its copy of A's list until it fetches a new one, so B refuses everyone until then, by design. One known gap is written down: the agent's proof does not name the specific action, so a proof intercepted in transit could be used once for a different action within a few seconds.

_Why it matters:_ this is the half of the headline claim that B can act on its own. The remaining step proves it with A completely off.

## 2026-10-22 — Where Phase 6 stands, and what can be shown today

**Commits:** none new in code; this entry records the state after pull request #103 (the publisher tool) was merged on 2026-10-22. Steps 1 and 2 were merged on 2026-10-18.

**Where we are:** three of the five Phase 6 steps are on the main branch: the checking logic for another company's agent, the company's own system listening for firings made from outside, and the independent publisher tool. A build-tool security notice that was failing the project's automatic security check was also fixed by pinning to a patched version. Still to build: the receiving side's regular fetching of the published list and its record-keeping (step 4), then a full two-company run with the first company completely switched off (step 5).

**Can a demo be shown?** Yes, for one company. Starting the demo with one command opens the dashboard, which shows every allow and deny as it happens; registering an agent, giving it one tool, watching it be allowed and then refused on another tool, and then firing it and watching the next call refused within about a second all works on screen. What cannot be shown yet is the cross-company part: it has no visual, and there is no one-command two-company run until step 5. It has only been rehearsed by us, not by someone who has never seen the project, so Phase 5's stranger check is still owed.

**Waiting on you:** whether step 5 should also add a small dashboard panel showing a company A agent being allowed and then refused after A's operator fires it, with A switched off. It would make the headline claim visible, but it is extra to the plan, so it is only built if you say yes.

_Why it matters:_ it tells you what you can honestly show an investor or a senior today, and what to wait for.

## 2026-10-21 — The tool that fires an agent from outside the company system

**Commits:** `c0d89c3` (one shared way to work out the list's address), `eb44e1a` (the publisher tool), `e14234b` (docs). Pushed to branch `feat/phase-6-publisher`; pull request #103 was merged on 2026-10-22. It also pins the build tool Vite to a fixed version, because a new security notice (high severity, development tooling only) appeared against the old one and was failing the automatic security check on the whole project.

**What happened:** until now, the "fired agents" list could only be produced by the company's own main system. That is the one thing the cross-company design cannot rely on, because the whole point is that firing an agent must still work when that system is switched off. This step builds the independent tool a security person runs from their own laptop to fire an agent and publish the updated list.

**How it works:** the tool keeps a small journal file, like a sign-in book. Each time someone fires an agent it adds one line (when, which agent slot, who did it, why), writes it to disk, and only then signs and posts a fresh list. Every list is rebuilt from that book plus any earlier copies it can verify as its own, so deleting or rolling back the tool's working files cannot make it forget a firing. It refuses to start from nothing by accident, and it will not initialise itself if a list it already signed exists anywhere. The security person names the agent by its credential file (the tool checks it is genuine), or by a number typed twice, because firing is permanent and a typo must not fire the wrong agent. It also re-signs the list every so often even when nothing changed, so the receiving companies can tell "nothing changed" from "the publisher has gone quiet".

**Checked against the real system:** the list this tool signs is accepted by the company's own revocation service, merged into its records, served back, and still there after that service restarts. We also deliberately broke the tool's safety rules twenty-nine ways and every break was caught by a test. Two real faults were found and fixed along the way: pressing Ctrl-C while the tool was busy could leave it waiting for the whole interval before stopping, and a crash while writing the journal could have left it unreadable and stopped the tool for good. It will also refuse to replace a good list if it is started with the wrong key, and it will not start a fresh list unless it has checked (or been told) that none exists. On Windows we found that a file another program is holding open cannot be replaced; the tool then reports "not published" rather than pretending, and leaves the previous list in place.

**Not finished:** the tool's signing key is still a development stand-in kept in an environment setting; it must move to the cloud key service before real use, and this is written down as a blocker. The journal is the record of who fired whom and why for now; copying it into the official audit log is a separate follow-up.

_Why it matters:_ this is the piece that makes "switch off the whole company and still revoke" actually possible.

## 2026-10-18 — A company's own system now listens for revocations made from outside it

**Commits:** `4fe8919` (shared list builder, size cap, stale-tolerant check), `5632686` (the merge and the stop-answering rule), `baef9d4` (docs). Pushed to branch `feat/phase-6-status-publication`; pull request #94 was merged on 2026-10-18.

**What happened:** last step we built the checking logic for a company B looking at another company's (A's) agent. This step handles the other half: when a security person at A fires an agent using the independent publisher (the tool that works even when A's main system is off), A's own main system has to learn about it too. Otherwise B would refuse the agent but A's own door staff would still let it in.

**How it works:** if you turn the feature on, A's revocation service now reads the published "fired agents" list every few seconds, checks it is really signed by A's own key, and copies every firing into its own records. Firings are only ever added, never removed, so there is nothing to disagree about. If it learns of a firing for an agent it knows, it cuts that agent off straight away and tells the vault, exactly as a normal revocation would. If it learns of one for an agent it has no record of (for example after restoring from an old backup), it still remembers the number so that it can never publish that agent as active. Each of these is written to the audit trail.

**The decision you made:** if A can't read the published list for longer than the allowed time, A stops answering "who is revoked", and A's own agents stop working until it can check again. You chose safety over keeping running. The allowed time is a setting with no default, and the whole feature is off unless you set the list's address, so nothing changes for anyone who isn't using it.

**Also fixed:** a signed list could previously be made to unpack into any size; it now has a 16 MB ceiling, which also protects the receiving side B.

**Still to do:** the publisher itself, the receiving-side poller, and the two-company end-to-end run with all of A switched off.

_Why it matters:_ without this, "fire an agent from outside" would work for other companies but silently not for the company that did the firing.

## 2026-10-17 — Phase 6 begins: how one company's system will check another company's agent

**Commits:** `95e1e8f` (tests get their own throwaway database), `681bd58` (the checking logic and a replay fix), `147dbdf` (docs). Pushed to branch `feat/phase-6-foreign-verifier`; pull request #93 was merged on 2026-10-18.

**What happened:** Phase 6 is the "it's big" milestone: two separate organisations, each with its own Custos, where one can trust the other's agents without phoning home. We settled the design first and wrote it down as a decision record (ADR 0014), then built its first piece.

**The design, in plain terms:** each organisation keeps a short list of the other organisations it trusts, with their public keys written in ahead of time. When an agent from another organisation shows up, the receiving side checks the agent's signed identity card against that list, checks that the agent really holds its own secret key, and checks a "banned agents" list that the other organisation publishes. None of that needs the other organisation's servers to be running. The banned list is posted somewhere independent and re-stamped regularly, so the receiving side can tell the difference between "nothing has changed" and "I haven't heard from them in too long", and refuses everyone from that organisation if the list gets too old. That is deliberate: it keeps a revoked agent from sneaking through just because a server was off.

**What shipped (the first building block):** the checking logic itself, with no network in it, and the test suite that goes with it. It refuses forged cards, tampered cards, copied cards used without the secret key, replayed requests, expired cards, banned agents, and a banned list that is too old, and each of those refusals has its own test. We also checked that the tests are strict: we deliberately broke the checking code eleven different ways and the tests caught every one.

**Also decided:** agents' identity cards currently never expire. We want them to end on a time limit, when their task is done, or when their credits run out; the time limit is part of this phase and the other two ride on revocation. It is logged on the Notion "additional features" page.

**Still to do:** the publisher that posts the banned list, the receiving-side poller, and the two-company end-to-end demo with the first company completely switched off. The earlier work to stop tests from filling the development database is bundled into the same pull request.

_Why it matters:_ this is the part that makes Custos more than a single-company tool. The hard rule for it, that the receiving side must work with the other side switched off, is now designed and has its first tested building block.

## 2026-10-16 — Clean slate for the development database, and a refreshed map of the code

**Commits:** not yet committed or pushed.

**What happened:** we emptied the development database and rebuilt it from the project's own setup files, so it now holds only what the project creates. It had filled up with thousands of leftover test records, and a few tables left behind by an unrelated experiment on another branch. We also refreshed the "map" of the code that Claude uses to find its way around quickly, so a new session starts with an accurate picture.

**How we checked:** the full test suite ran against the empty database. Everything passed except one vault test, which could not start because the code editor itself was using the network port that test needs. That is a clash on this computer, not a fault in Custos, and the test passed before.

**The permanent fix:** each test run now creates its own throwaway database, runs all the project's setup steps on it, and deletes it when finished. The shared development database is no longer touched by tests, so it cannot fill up again and tests always start from a known-clean state. If a run is killed halfway, the next run cleans up its leftovers. We ran the whole suite several times and the development database's contents did not change at all. One Dependabot update (Vite, the front-end build tool) was deliberately left open, and an unused project ("zelosify recruit") was removed from Docker to free disk space.

_Why it matters:_ tests run against a known-clean database are easier to trust, and the next work session starts from a current map instead of a stale one.

## 2026-10-13 — A test that got slower every time we ran the tests

**Commits:** branch `fix/audit-test-scales-with-dev-db`; pull request number in `docs/state.md`.

**What happened:** while upgrading the test tool, one audit test started failing. It was not the upgrade: the same test also failed on the current code. Every time the full test suite runs it leaves records in the shared development database, and that test checked the signature of every record ever written. It had grown from seconds to about 25, and under load it passed the 30-second limit. It never failed on the automatic checks because they always start from an empty database.

**The fix:** the test now looks only at its own record and checks that one signature, which takes about 5 seconds instead of 25. It still tests exactly what it was meant to test.

**Still to do:** that one test still has the server sign every stored record on each read (about 5 seconds now), and the development database keeps growing. The other audit tests only look at their own agent's records and are fast. The real remedy is tests that clean up after themselves, or an occasional reset of the development database (which deletes its data, so it needs your yes).

_Why it matters:_ a test that quietly gets slower every run eventually fails for no real reason, and people stop trusting failures.

## 2026-10-13 — Fixing a dependency checker that had never worked on our container files

**Commits:** branch `fix/dependabot-docker-compose`; pull request number in `docs/state.md`.

**What we found:** the automatic tool that proposes dependency updates has a section for container images. It was pointed at a folder that holds a different kind of container file than the one it knows how to read, so that section had silently failed on every weekly run since the project was set up. It only showed up now because changing the tool's settings made it run everything again.

**The fix:** a one-word change so it reads the kind of file we actually have. Once it works it will start suggesting updates for the database and cache images. Big version jumps in those are your call.

**Also in this change:** the tool used to bundle every developer-tool update into one pull request, so a single risky upgrade made the whole bundle fail (twice). It now bundles only small updates; big version jumps arrive one at a time so each can be judged on its own. Three upgrades are put on hold on purpose, with the reason written next to each.

_Why it matters:_ a checker that fails quietly is the same as no checker; this puts the container images under the same watch as everything else.

## 2026-10-13 — Merge mix-up found and fixed; a broken release setting reverted

**Commits:** branch `fix/land-stack-and-revert-changesets-action`; pull request number in `docs/state.md`.

**What happened:** the five pull requests were set up as a chain, each built on the one before. When they were merged, only the first one went into the main codebase. The other four each merged into the branch beneath them, so the revocation speed-up, the design record, the dependency settings and the new refresh were not on the main codebase yet. We caught it by checking what the main codebase actually contained rather than trusting the green "merged" labels.

**A second problem, predicted:** an automatic tool update for our release automation was also merged. We had flagged it as unsafe because it needs a newer version of a tool we haven't adopted, and the release run on the main codebase failed with exactly that message. Nothing was published (we don't publish yet), but every merge would have shown a red failure.

**The fix:** one pull request that brings in the remaining four, with no conflicts, and puts the release automation back on the version that works. The settings that stop that tool update from being proposed again come in with it.

**Lesson:** chains of dependent pull requests are not worth it when merging is a manual click. From now on each pull request goes straight to the main codebase, one at a time.

_Why it matters:_ the work is not finished until it is on the main codebase, and a red release run would have hidden real failures later.

## 2026-10-13 — The vault now refreshes revocations from one small signed page

**Commits:** branch `feat/vault-status-list-resync`; pull request number in `docs/state.md`. This builds the design you approved earlier today (ADR 0013).

**What shipped:** the vault's ten-second safety-net refresh used to download every revocation notice ever issued and re-check each one. It now fetches a single 1-kilobyte signed page that marks each revoked agent with one bit, checks one signature, and merges it in. With about eleven hundred revocations that is the difference between several seconds of checking and a couple of milliseconds, and it stays flat as the list grows.

**Safety properties, each with a test that tries to break it:** a page signed by the wrong key, altered after signing, naming the wrong issuer, or for the wrong purpose is refused and changes nothing. A page can only add revocations, never remove one. Freshness comes from the page's signed timestamp, so replaying an old page buys only what is left of its window; and a push alone no longer counts as proof that the vault is up to date. An agent the vault has never been told about is refused, and the audit log says that, not "revoked".

**Proof:** the full test suites and end-to-end tests pass. The real services were also run with the instant notice switched off, so only the new refresh could tell the vault: the revoked agent was cut off within 6 seconds.

**Worth knowing:** the revocation service and the vault now rely on their clocks agreeing to within a few seconds (a setting, five by default). If they drift further apart the vault refuses the page and, past the freshness limit, refuses every call rather than guess. The refusal message says to check the clocks.

_Why it matters:_ the "revoked in under a second" promise no longer slows down as the number of revoked agents grows.

## 2026-10-13 — The revocation list is no longer re-signed on every request

**Commits:** branch `perf/revocation-memoize-tombstones`; pull request number in `docs/state.md`. Also records your approval of the plan to make revocation refresh cheap at scale (ADR 0013); that bigger change is next.

**What shipped:** the revocation service used to re-sign every "this agent is revoked" notice each time anyone asked for the list: 1.3 seconds of work per request with about a thousand revocations, and the dashboard asked every 1.5 seconds. It now remembers the signed notices (they never change once issued), so the same request takes 17 to 38 milliseconds. A new revocation signs only itself.

**Proof:** new automated tests show a notice is signed once and reused, that a changed notice is always signed afresh (so a stale one can never be served), and that a signing failure is not remembered. The real service was measured before and after.

_Why it matters:_ an open dashboard, which the demo asks people to keep on screen, no longer keeps the revocation service busy, so instant revocations are not competing with it.

## 2026-10-13 — A measured plan for making revocation cheap at scale (proposal, no code yet)

**Commits:** branch `docs/adr-0013-status-list-resync`; pull request number in `docs/state.md`. Nothing is built; this is a design proposal for your decision.

**What we found:** with about a thousand revoked agents, the vault's safety-net refresh asks the revocation service for the full list of revocation notices (315 KiB) and the service signs every one of them again (1.3 seconds). If the vault restarts it also re-checks every one (3.5 seconds). These grow with every revocation ever made. The standards-based alternative, one small signed page (1 KiB) that marks each revoked agent with a single bit, costs 28 milliseconds and 2 milliseconds to check, however many agents there are.

**The proposal:** the vault refreshes from that signed page instead, and the instant notices stay exactly as they are. The page carries a signed timestamp, so an old copy replayed by an attacker can no longer pass as fresh. It relies on each pass being tied to an agent the vault has seen recently, which holds today and needs a rethink only if passes are ever made to survive a vault restart.

**Also found:** the dashboard asks for the expensive full list every 1.5 seconds, so an open dashboard keeps the revocation service busy, and the demo tells people to keep it open. A small separate fix (remember the signed notices instead of re-signing) removes that and should land before the demo is shown to anyone.

_Why it matters:_ the "revoked in under a second" promise has to keep holding at thousands of agents, not just hundreds. This is the change that makes that true, and it needs two decisions from you before anyone writes code.

## 2026-10-12 — One command to run the whole product locally

**Commits:** branch `feat/demo-command`; pull request number in `docs/state.md`. Also: the revocation-key change from yesterday (pull request #67) was merged into the main codebase.

**What shipped:** `pnpm demo`. Before, seeing Custos work meant opening five terminals, pasting keys into each in the right order and generating secrets by hand. Now one command checks the ports are free, builds, creates the keys it needs, starts all five services in order, stores two stand-in tools, and prints where to look and the one key you need. Press Ctrl-C and it stops everything and cancels the keys it created.

**How it stays safe:** the secrets it generates are held in memory and never printed or saved to a file; each service is given only the secrets it needs (the audit service never sees the vault's master key); old settings left in your terminal can't leak in or cause clashes; the keys it creates expire after 12 hours even if it is killed. If any service fails to start, or one dies later, it shuts the rest down rather than leaving a half-working system.

**Proof:** automated tests cover all of that against the real database. The real thing was also run: the whole walkthrough (register an agent, refused before a grant, allowed after, the other tool still refused, revoked and cut off) worked, and killing one service shut the others down with every port freed and every key cancelled. Not tested automatically: pressing Ctrl-C itself.

**Also this week:** all seven waiting dependency updates were refreshed. Five pass every check and look safe. Two are wrong to merge: the release-automation update needs a newer version of a tool we haven't adopted, and the developer-tool bundle pulls in a TypeScript version our linter doesn't support yet. A configuration change now tells Dependabot to stop proposing those two upgrades, so they won't come back until the tools catch up.

_Why it matters:_ this is what a senior engineer or a first customer will try first. It turns "an afternoon of setup" into one command.

## 2026-10-11 — The revocation service keeps the same signing identity across restarts

**Commits:** branch `feat/revocation-stable-key`, pull request #67 (open, awaiting CI and review); also carries the previous merge's bookkeeping.

**What shipped:** the service that signs "this agent is revoked" notices used to invent a brand-new signing key every time it started. Everything that listens to it (the vault, any outside checker) remembers its key, so each restart forced them to throw that memory away and re-check every revocation ever issued. Now the service is given a secret seed at start-up and always derives the same key from it. It refuses to start without one, rather than quietly falling back to a throwaway key.

**Proof:** tests start the service twice from the same seed and show it publishes the same key and hands out byte-for-byte identical signed notices; a different seed gives a different key; a missing or malformed seed stops the service. The real services were also started: refused without the seed, same key after a restart.

**Caveats:** the seed is a secret kept in the environment, the same stage as the identity service's dev key; moving it into AWS KMS is later work. Anyone starting revocation by hand now has to set the seed (the README says how). Changing the seed is a deliberate key change, and everything listening re-checks once.

_Why it matters:_ restarting the revocation service no longer makes the rest of the system redo work proportional to every revocation ever made, and it removes the everyday trigger for the bug found on 2026-10-08. The vault's check-the-key-again safeguard from that fix stays, because it still protects against a deliberate seed change.

## 2026-10-11 — Instant revokes stay instant, and keys are locked down on Windows

**Commits:** `5532696`, `271dcf9`, `b985976`, `04ab4fb` on branch `fix/vault-resync-cost`, pushed 2026-10-11 as pull request #65, which passed CI and was merged into the main codebase the same day.

**What shipped:** the two small fixes from the previous entry.

- **Revocation stays responsive.** The vault now remembers which revocation notices it has already checked, so its 10-second refresh only checks new ones instead of the whole growing list. Measured on the running system with about a thousand revocations: before, a revocation sent during the vault's start-up check was held for almost two seconds (right at the point where it gives up); after, it goes straight through. When it does have to check many, it pauses every so often so incoming revocations and agent calls are not stuck waiting. It forgets what it checked if the revocation service's signing key changes, so a notice is never trusted without a proper check.
- **Private keys are locked on Windows.** An agent's key file and the operator's sign-in key are now readable only by the person who created them, even on a second drive. If Windows refuses to apply that, the command fails rather than leave the key exposed.

**Proof:** new automated tests (the three behavioural ones failed before the fix), a test that reads the real Windows permissions back, and the full suite, end-to-end tests, lint and type checks all pass. The scenario was also re-run against the real running services, old code against new.

_Why it matters:_ the "revoked in under a second" promise no longer weakens as revocations accumulate, and other users of the same PC can no longer read an agent's key. An outside reviewer would have found both.

## 2026-10-11 — Why an instant revoke sometimes isn't instant, and what's next

**Commits:** branch `docs/handover-2026-10-11` (documentation only), pushed 2026-10-11 as pull request #64. The fix for the restart bug (previous entry) reached the main codebase as PR #63.

**What we found:** during the dry run, one revoke reported that the instant "this agent is revoked" notice wasn't delivered, though the agent was still blocked a few seconds later. We traced it. Every 10 seconds the vault re-reads the entire list of revoked agents and re-checks the signature on every entry, and while it does that it can't answer anything else. With a few hundred revocations that takes about a second; as the list grew in testing, it passed two seconds, and the instant notice gave up waiting. Security held throughout (the agent was always blocked within about 10 seconds), but the "instant" part of the promise degrades as revocations pile up.

**Also found:** on Windows, an agent's private key file can be readable by other users of the same PC when the project sits on a second drive (like `E:`). Linux and macOS already lock it down.

**What's decided and what isn't:** the fixes are designed and small: stop re-checking entries already checked, let the vault keep answering during long checks, and lock the key file on Windows. A bigger, standards-based redesign (checking one signed page for everyone) is planned for later with its own design record. Nothing is built yet; the next session starts by choosing which to do, and whether to polish the setup into a single command before showing Custos to a senior engineer.

_Why it matters:_ these are exactly the problems an outside reviewer or early customer would hit. Finding them in our own testing, with the cause measured rather than guessed, means they can be fixed before anyone else sees them.

## 2026-10-08 — A security bug found and fixed before the first outside tester

**Commits:** `0227ec8` on branch `fix/vault-revocation-key-rotation`, pushed 2026-10-08 with pull request #63 open.

**What happened:** before handing the README to someone who has never seen Custos (the last check for the minimum product), we did a full dry run from a fresh download of the public repository, following the README word for word. It mostly matched. But in one situation, restarting the service that handles revocations, **a revoked agent kept working**. That breaks Custos's core promise.

- **Why:** that service gets a new signing key every time it starts. The vault (where agents' calls are checked) had memorised the old key forever, so it rejected every new "this agent is revoked" notice. Worse, it still told itself it was up to date, so the safety net (refuse everything when you fall behind) never triggered.
- **The fix:** when a notice doesn't check out, the vault fetches the service's current public key once and tries again (limited to once every few seconds, so nobody can abuse it to flood the service). And if any notice still can't be verified, the vault no longer considers itself up to date: within 30 seconds it refuses all calls rather than trusting an incomplete list.
- **Proof:** new automated tests reproduce the bug (they failed before the fix and pass after), and the real scenario was re-run: after a restart, revoking an agent cut it off at once.
- **A brief for the outside tester** is ready (`docs/readme-test.md`): what to do, what counts as a pass, and what to record.

_Why it matters:_ this is the reason to test before a launch, not after. A security product whose kill switch quietly fails after a routine restart would lose trust immediately. The dry run caught it before any outsider did.

## 2026-10-08 — Custos is open source (Apache-2.0), with a public landing page

**Commits:** `ce25a6c` on branch `chore/open-source-apache-2.0`, pushed 2026-10-08 with pull request #62 open. It also carries the threat-model commit `9d75142` (next entry). The GitHub repository itself is still private.

**What shipped:**

- **A licence.** Custos now carries the Apache License 2.0, the standard licence for security and infrastructure software. Anyone may use, change and build on the code, provided they keep the licence notice. It includes a patent promise, which companies' legal teams look for before adopting a tool. It was chosen over AGPL (which would have stopped others hosting Custos but scares off many companies) and MIT (simpler, but with no patent promise). The reasoning is in ADR 0011.
- **A new framing.** The README now presents Custos as an early-stage, open-source developer platform for AI agents, building toward a hosted service. It's honest about the stage: today developers run it themselves, and the hosted version is the goal.
- **A landing page at [custoss.dev](https://custoss.dev)**, on Vercel, with a "coming soon" early-access call to action.

_Why it matters:_ an open-source licence lets developers try Custos without a sales conversation. For an infrastructure product, that is usually how adoption starts. It also makes Custos eligible for programs aimed at open-source and early-stage developer tools. **Still to do by hand:** making the GitHub repository public, after a final check of its history. Once public, code released under this licence can't be taken back.

## 2026-10-08 — The security phase is finished: a written threat model

**Commits:** `9d75142`, pushed 2026-10-08 as part of pull request #62. Single sign-on (previous entry) reached the main codebase as PR #61.

**What shipped:** `docs/threat-model.md`, a plain statement of what Custos protects, who it protects against, and where its protection stops.

- **Every protection points at its proof.** For each attack (a stolen agent file, a replayed request, a forged audit entry, a fake certificate, a forged login) the document names the automated test that shows the attack failing. A reviewer can check the claims instead of trusting them.
- **The gaps are written down, not hidden.** For example: anyone with direct access to the database is trusted completely; a stolen 60-second access pass works until it expires; the public activity feed shows administrators' email addresses. Each gap has a reason and a planned fix where one exists.
- **One gap closed while writing it.** Nothing tested directly that an agent never receives the real tool password. A check now does, and it was shown to fail when a leak was deliberately introduced.
- The README and architecture notes were brought up to date with how registration and admin sign-in now work.

_Why it matters:_ a threat model is the first document a security buyer or auditor asks for. With it, the security-hardening phase is finished. Next is having someone other than the author follow the README from scratch, which is the last check before the minimum product is complete.

## 2026-10-08 — Administrators sign in with their company account

**Commits:** branch `feat/phase-5b-sso`, merged to the main codebase as PR #61. Certificate security between the services (previous entry) reached the main codebase as PR #60.

**What shipped:** administrators no longer need a long-lived Custos key. They type `custos login`, sign in on their company's usual login page (anything that speaks the OpenID Connect standard: Okta, Microsoft Entra, Google Workspace, Keycloak), and get a key that lasts one working day.

- **Access follows the company.** Who may administer Custos comes from their company groups (for example, "custos-admins"). Someone who leaves is disabled at the company login and loses access within a day at most, or at once if an administrator cancels their key.
- **The audit trail names people.** Every admin action is now recorded under the person's email, not just a key number.
- **The key is handled like a password.** It's saved in a private file and never shown on screen.
- **A security bug caught by our own tests, before it shipped.** The standard login library, by default, trusts a login token without checking its signature in one situation, relying on the encrypted connection instead. Our test with a forged token showed it was accepted. Custos now always checks the signature. This is exactly why every security control here is proven against an attack, not just the normal case.
- **Proven against a real login system** (Keycloak, the open-source standard): a person in the right group gets in with the right permissions; a person in no group is refused; a wrong password never reaches Custos. Forged, expired, wrongly addressed and replayed login tokens are each refused.

_Why it matters:_ single sign-on is a checkbox on every enterprise security questionnaire. With this, all ten of the security-hardening checks are proven, and the remaining work in this phase is writing up the threat model.

## 2026-10-07 — Custos's services now prove who they are to each other with certificates

**Commits:** branch `feat/phase-5b-mtls-services`, with a pull request open. Part 1 (the gatekeeper) reached the main codebase as PR #55, after two dependency-security fixes (#56, #59).

**What shipped:** Custos's own services can now drop their service passwords (API keys) entirely and identify themselves to each other with digital certificates, through the Envoy gatekeeper built last week.

- **The gatekeeper proves itself too.** While building this we found that, on a developer's machine, the gatekeeper's connections look exactly like any other program on that machine. So "trust the note if it comes from the gatekeeper's address" wouldn't have stopped a local attacker. With the founder's approval, the gatekeeper now presents its own certificate to each service, and a service believes the gatekeeper's "this caller is the vault" note **only** on a connection that certificate has proven. Any other program sending that note is ignored, and a genuine service trying to sneak past the gatekeeper is disconnected.
- **Each service checks its own certificate when it starts.** A service given another service's certificate, an expired one, or both a password and a certificate refuses to start, rather than misbehaving later.
- **The audit trail names services by certificate.** For example, "the identity service reserved this agent's revocation slot" is now backed by that service's certificate, not a shared password.
- **Optional.** The quickstart still uses simple service keys; one command (`pnpm dev:mtls`) switches a developer's setup to certificates.
- **Proven three ways:**
  - automated tests with real certificates
  - a full agent lifecycle with the real services behind the real gatekeeper and **no service passwords at all**; turning the certificate check off on purpose makes it fail, so the test genuinely proves it
  - a hands-on run of the finished programs

_Why it matters:_ mutual TLS between services is what security reviewers expect from a "zero trust" system, and two of the ten security checks this phase must pass were about it. Both are now proven. What remains in this security phase is single sign-on for administrators, then writing up the threat model.

## 2026-10-03 — Certificate-based security for Custos's own services (part 1: the gatekeeper)

**Commits:** branch `feat/phase-5b-mtls-proxy` (PR #55), rebased onto the merged dependency fixes (#56, #59). Nothing uses it yet; the next step connects the services to it.

**What shipped:** the foundation for mTLS, where Custos's own services prove who they are with digital certificates instead of passwords. Certificates are much harder to steal or misuse than a password-like key.

- **A gatekeeper (Envoy).** A widely used security proxy now stands in front of the revocation and audit services. Every caller must present a certificate issued by Custos's own certificate authority, carrying the right name. Each door has its own guest list: only the identity service may reserve revocation slots, and only the three services that write audit records may write to the audit log.
- **No way to fake who's calling.** The gatekeeper throws away any "I am the vault" note a caller attaches, and writes its own, based on the certificate it actually checked.
- **Certificates made with OpenSSL, the most widely audited security toolkit,** inside a locked-down container. No new code libraries were added, and no private keys are stored in the codebase.
- **Proven against the real thing:** 17 automated tests run the real gatekeeper. A genuine certificate gets through. No certificate, an expired one, one from the wrong authority, a self-made one, one with the wrong name, and a genuine one for the wrong service are each turned away, each for its specific reason. We also broke the configuration on purpose, twice, to confirm the tests catch it.
- **Two design decisions, made with the founder:** Envoy rather than nginx, because it checks certificate names and protects the identity note out of the box; OpenSSL in a container rather than an extra code library, because the library would have run inside the admin tool, which has database access. Both are written up in a decision record (ADR 0009).
- **Measured, then dropped:** the idea of caching key checks. Checking a key takes under a millisecond and a half, and never slows an agent's request, so there's nothing to gain.

_Why it matters:_ security buyers expect service-to-service traffic to use mutual TLS; it's the industry standard for "zero trust" inside a system. Next, the services start using this gatekeeper, then administrators get company single sign-on.

## 2026-10-07 — Two newly reported vulnerabilities fixed by upgrading

**Commits:** branch `fix/deps-shell-quote-source-map-js`, with a pull request open. PR #56 (the narrow security-check exemption for `braces`) is merged.

**What happened:** over the weekend two more vulnerabilities were published in small libraries buried in Custos's dependencies, and the automated security check (correctly) started blocking every change again. Unlike last week's case, **both already have fixed versions**, so these were upgraded rather than exempted.

- **`shell-quote`, rated critical** (a way to inject shell commands). It arrives through a database driver for a different database (EdgeDB) that our database library installs as an optional extra. Custos never uses that driver, but it was installed, so it's now forced to the fixed version.
- **`source-map-js`, rated high** (a way to make a program hang). It is only used by our build and test tools, never by a running service. Also forced to the fixed version.

**Checked:** the full suite of automated checks, including the end-to-end tests that run the whole agent lifecycle, passes on the upgraded versions, and the security check is clean again.

_Why it matters:_ the security gate is doing its job: it caught both within days of publication, and both were fixed the same way as earlier ones, with the smallest targeted upgrade. It also unblocks the certificate-security work (mTLS) waiting to merge.

## 2026-10-03 — Security check unblocked for a vulnerability with no fix yet

**Commits:** branch `ci/ignore-braces-ghsa`, with a pull request open.

**What happened:** today a high-severity vulnerability was published in `braces`, a small file-pattern library used deep inside our developer tools. No fixed version exists yet. Our automated security check fails any change while a known high-severity vulnerability is present, so every pull request, including the mTLS work, was blocked.

**What we checked:** the vulnerable library is **not part of any running Custos service**. It only reaches build and test tools, and those are only ever given our own file patterns, which the attack needs an attacker to control. The production-only security check is clean.

**What changed:** with the founder's approval, the security check now skips **this one vulnerability only**, recorded with the date and the reason. Every other vulnerability, in production or developer tools, still blocks a change. The exemption comes out as soon as a fixed version is released.

_Why it matters:_ the security gate stays strict without blocking all work on a problem that can't currently be fixed and doesn't affect the product. It's the narrow, documented exception a security reviewer would expect, not a quiet loosening of the rules.

## 2026-10-02 — Housekeeping: unused code removed

**Commits:** branch `chore/remove-dead-code`, with a pull request open. The audit-trail work (previous entry) reached the main codebase as PR #53.

**What changed:** a code-scanning tool listed everything in the codebase that nothing seems to use, and each item was checked by hand. Ten unused type definitions, one unused export and one redundant library listing were removed: 18 lines, all deletions. Most of what the tool flagged turned out to be in use in ways it can't see (configuration files, setup scripts, a security-related version pin), and those were kept and written down so nobody deletes them later. All automated checks pass, unchanged.

_Why it matters:_ less code that does nothing means less to read and nothing to mislead the next person. One fewer library is listed directly, though it is still installed because another library needs it.

## 2026-10-02 — The audit trail now records the administrators too

**Commits:** branch `feat/phase-5b-audit-principal`, with a pull request open. The previous step (keys enforced on every admin action) reached the main codebase as PR #52.

**What shipped:** every admin action now appears in the signed, tamper-evident audit log, naming the key that did it.

- **Who did what to each agent.** An agent's history now shows its registration and who approved it, every tool it was granted and by whom, and who revoked it and why, alongside the agent's own actions. Tested live: one agent's log showed five verified entries: its revocation slot being reserved (by the identity service), registered, granted a tool, using it, and revoked (by the administrator).
- **Refused attempts are recorded too.** If someone with a valid key tries something their key doesn't allow, for example revoking an agent with a key only meant for granting tools, the attempt is refused and recorded with their name.
- **What isn't recorded, on purpose:** attempts with no valid key at all. There is no one to attribute them to, and recording them would let anyone fill the evidence log with junk. They are still written to the services' own logs.
- **The dashboard** now shows who acted, an agent or a named administrator, in its live feed.

_Why it matters:_ for DPDP-style compliance the question isn't only "what did the agent do", it's "who let it". The audit trail now answers both, with every entry signed and checkable by an auditor without trusting Custos. With this, the API-key part of the admin-security step is finished. Next comes certificate-based authentication between services (mTLS), then single sign-on for administrators.

## 2026-10-02 — The locks are on: admin actions and internal calls now need a key

**Commits:** branch `feat/phase-5b-control-plane-wiring`, with a pull request open. The previous step's key machinery reached the main codebase as PR #51.

**What shipped:** the keys built earlier today are now required on every door that matters.

- **Admin actions need an operator key:** registering an agent, granting it a tool, storing a tool's password, and revoking an agent. Without a valid key with the right permission, every one is refused with the same "unauthorized" answer.
- **Custos's own parts prove who they are to each other.** The identity service needs its own key to reserve a revocation slot for a new agent. The vault needs its own key to write to the audit log. Each service checks its key when it starts, and refuses to start with a missing, cancelled or wrong one, rather than failing quietly later.
- **The forged-audit-record hole is closed.** Writing to the audit log now needs a key that only the vault holds. Tested live: a fake record sent straight to the audit service was refused and never stored. This was the hole found last week; it's the reason this step was prioritised.
- **Agents still need no admin key.** An agent using its tools needs only its own identity, so a compromised agent can't grant itself extra tools.
- **One command for local setup.** `pnpm custos-admin dev-keys` makes the three keys a developer needs. The quickstart guide was updated and the whole walkthrough was run live against real running services, from registration through revocation to the signed audit trail.

_Why it matters:_ until today, anyone who could reach Custos's network could register agents, grant permissions or revoke agents. Now every one of those actions needs a key, which can be issued, given an expiry date and cancelled. The next piece makes every admin action show up in the audit log with who did it, so the trail covers the administrators as well as the agents.

## 2026-10-02 — Keys for administrators and services (built, not yet switched on)

**Commits:** `9585ef1` and follow-up doc commits on branch `feat/phase-5b-api-keys`, pushed 2026-10-02 with a pull request open. The push was briefly held up because Windows had reserved a block of network ports one older test needs; releasing them fixed it, and every automated check then passed.

**What shipped:** the machinery for the "locks on the administrator and internal doors" step designed last week.

- **Keys.** Each administrator and each Custos component can be given its own key, a long random string starting `custos_operator_` or `custos_service_`. That prefix lets GitHub's leak scanners spot one that is accidentally published. Custos keeps only a fingerprint of each key, not the key itself, so even a stolen database copy doesn't give an attacker working keys. A key is shown once, when created, and every key has an expiry date (90 days by default).
- **Permissions.** Each key carries a list of what it may do, for example "register agents" or "write audit records". Administrator keys can never hold the two permissions reserved for Custos's own components, so an administrator can't, for example, forge audit records.
- **One answer for every refusal.** A missing key, a wrong key, an expired key and a key without the right permission all get the same "unauthorized" reply, so someone probing can't learn which check they failed. After 10 failed attempts in 5 minutes from one address, that address is shut out for 15 minutes.
- **`custos-admin`.** A command for creating, listing and cancelling keys. It works only with direct access to Custos's database, the same level of access needed to set Custos up, so there is no web page an attacker could use to create the first key.

- **Leak detection.** GitHub's automated secret scan now recognises a leaked Custos key on its own. Before this change it didn't: a test showed a real key slipping past the standard rules. The scan had also flagged some deliberately fake keys in the tests; those exact fakes are now marked as known-safe.

_Why it matters:_ this is the half of the audit-log fix that does the checking. The next piece puts these locks on the actual doors: registering agents, granting permissions, revoking agents, and above all writing audit records, which anyone can still do today. That is when the audit trail becomes trustworthy evidence.

## 2026-10-02 — Proof-of-ownership check is live on main; next-step design pushed for review

**Commits:** PR #47 merged into `main` on 2026-10-01. Branch `docs/phase-5b-step4-decisions` was rebased onto `main` and pushed. It holds the design record ADR 0008 and these documentation updates, and has a pull request open.

**Status:** No new code. Step 3, which checks that whoever presents an agent's ID card actually holds that agent's private key, is now in the main codebase. A stolen ID card on its own no longer gets anyone a tool token.

_Why it matters:_ all three agent-identity steps of this hardening phase are now in one place. The next step puts locks on the administrator and internal doors. The two remaining decisions were made the same day. The audit log stays readable without a key for now; it gets locked once the dashboard has a proper login. Every Custos service checks keys against one shared list, which lets a key be cancelled instantly. The design is now fully approved, so building can start once this documentation is merged.

Also added a house rule (`instructions.md` §7): commits and pull requests carry no "generated by AI" footer or credit line.

## 2026-10-01 — Real AWS key verified; next security step designed and approved

**Commits:** `bf98989` (design record ADR 0008) and this documentation update, on branch `docs/phase-5b-step4-decisions`. Local, not yet pushed. **PR #47** is open: it carries step 3 (from the previous entry) into the main codebase. Step 3 had been merged into a side branch by mistake, so it isn't live until #47 merges.

**Status:** No new code. Two things happened: a real-world check, and a design decision.

**1. Custos now works with a real Amazon key vault (AWS KMS).** Until now, the part of Custos that signs every agent's ID card had only been tested against a simulation of Amazon's key service. Today it ran against the real thing, in a fresh AWS account: a real key, locked inside Amazon's hardware, signed an agent's ID card, and Custos's own checks confirmed the signature. All 3 checks passed. The test key was scheduled for deletion straight away, so the cost was about a tenth of a US cent, normally covered by AWS's sign-up credit.

_Why it matters:_ "our signing keys live in hardware that can sign but can never be copied out" is now a demonstrated fact, not a plan.

**2. Locks for the managers' office and the internal mail.** Steps 1–3 gave agents proper ID badges. But the doors used by administrators, and the notes Custos's own parts send each other, still have no locks. The review for this next step found one hole worse than expected: **anyone could insert a fake entry into the audit log, and Custos would stamp it as official.** For a product whose pitch includes trustworthy compliance evidence, that's the hole to close first.

The design (ADR 0008) and two decisions, approved today:

- **Only an administrator can create an agent.** The organisation decides which agents exist, not whoever happens to connect.
- **Custos's own parts must prove who they are to each other.** Only genuine Custos parts can write to the audit log or to the revocation list.

Two smaller design choices are still open for the founder: whether the audit log stays readable without a login for now, and how keys are checked behind the scenes. Nothing is being built until those are settled, in a fresh session.

**New habit:** features added beyond the original plan are now recorded on a new Notion page, _"13 — Additional features (beyond the original plan)"_, in plain language with a one-line pitch each, so nothing useful gets forgotten when talking to investors. It starts with five entries, two approved today and three already built.

**Next up:** Merge #47. Decide the two open questions. Then build step 4, starting with administrator and service keys.

---

## 2026-09-25 — Phase 5b step 3: a stolen agent ID file is now worthless

**Commits:**

- PR #43 (stacked on PR #41): `05c1fe0`, `313926b`, `35342f1`, `1e14842`, plus this log entry. Pushed to `origin/feat/phase-5b-proof-of-possession`. It merges after #41.
- PR #42 (`ce37156`): a small fix to the automated secret scanner. It had mistaken a public AWS setting name for a leaked password and was blocking #41.

**Status:** Implemented and passing every local check. It was also tried by hand against the real running system: the real agent works; someone holding a copy of its ID file does not; and a captured request, sent a second time, is refused.

**What this is:** The final piece of the gap found in last week's security review. Previously, anyone who copied an agent's ID file (`agent.json`) could act as that agent. Now every request for access must also be signed, on the spot, with the agent's private key, which never leaves the agent's machine. The ID file alone gets you nothing.

**How it works:**

- Each time an agent asks the vault for an access pass, it attaches a fresh signature made with its private key. The signature is addressed to this specific vault, is only valid for about a minute, and carries a one-time serial number.
- The vault checks that signature against the public key printed inside the agent's ID card. Only the real agent's private key can produce a matching signature.
- The vault remembers every serial number it has accepted. Someone who eavesdrops on a real request and sends it again is refused as a replay.
- An impostor is stopped before the vault reveals anything about the agent: whether it's been revoked, or what it's allowed to use.

**Also found and fixed:**

- **The secret scanner in the automated checks cried wolf.** It flagged the public name of an AWS key type as a leaked password. The exemption is exact, and was tested to still catch a real secret in the same position.
- **A hidden flaw in one automated test.** Two simulated deployments in a row shared network ports, which made the second one's safety check fail. Custos correctly refused everything, but the test was checking the wrong thing. Each simulated deployment now gets its own ports.

**Why it matters:** "What happens if an attacker steals the agent's credentials?" is one of the first questions a security buyer asks. The answer is now: a copied ID file is useless without a private key that never leaves the agent, and even a recorded request can't be reused. That's a concrete, demonstrable claim, proven by automated tests on every change.

**Next up:** Merge #42, then #41, then #43. Then step 4: logins for administrators, so only authorised operators can store tool passwords, grant access, or revoke agents. Run the real-AWS key check once the account is ready.

---

## 2026-09-25 — Phase 5b: agents hold their own keys; Custos signs their ID cards

**Commits:** `506f8ff`, `6b646ec`, `7f9398b`, `2a815ef`, `b4d68ba`, `ac5b089` (plus this log entry). Pushed to `origin/feat/phase-5b-issuer-key`, open as PR #41, awaiting CI and merge. PRs #39 and #40 (Phase 5 build and the Phase 5b design) are merged.

**Status:** Steps 1 and 2 of the five-step security hardening are implemented and passing every local check, including the full end-to-end tests. One piece is unverified: the Amazon key-protection service (AWS KMS) connection has never talked to real AWS, because the AWS account is still being set up.

**What this is:** Last week's review found that an agent's ID file alone was enough to impersonate it, and the design to fix that was agreed. This is the first half of the fix: who holds which key.

**How it works now:**

- **The agent makes its own secret key, on its own machine.** When an agent registers, it creates a key pair locally and sends Custos only the public half, plus a signature proving it really holds the private half. The private key never leaves the agent: Custos never receives it, stores it, or logs it. The command-line tool saves it to a separate file, won't overwrite an existing one, and never prints it.
- **Custos now signs every agent's ID card, like a passport office.** Before, each ID card was effectively signed by the agent itself: "I am agent X, signed agent X", which proves nothing about who vouched for it. Now the company's Custos installation signs it: "we registered this agent, and this is its public key". Anyone can check that signature against Custos's published key, offline.
- **Custos's own signing key survives restarts.** On a developer's machine it's derived from a secret setting; in production it lives in AWS KMS, where it can sign but can never be copied out. The service refuses to start without it rather than invent a temporary key. A temporary key would silently invalidate every ID card the next time the service restarted.
- **The access vault only trusts that one passport office.** An ID card signed by anyone else, including one an attacker signs for themselves, is refused before anything else is looked at.

**Found and fixed while building it:**

- Without that "trust only one passport office" rule, anyone with their own web domain could have printed themselves a valid-looking agent ID.
- The vault was checking whether an agent was revoked before checking the ID card was genuine, so a forged card's claimed name could end up in the audit log. The order is fixed.
- A test that occasionally failed under load was tracked to its cause and fixed.

**Why it matters:** This is the foundation that makes a stolen ID file worthless. The next step (step 3) makes the vault demand a fresh signature from the agent's private key before it hands out any access pass. After that, copying `agent.json` gets an attacker nothing. It also sets up the next big milestone: when two companies need to trust each other's agents, each will only need to trust the other's one "passport office" key.

**Next up:** Merge PR #41 once CI is green. Then step 3: proof of possession on every access request. Run the real-KMS check once the AWS account is ready.

---

## 2026-09-25 — Phase 5 build finished; security gaps found and the fix designed

**Commits:**

- PR #39, on `feat/phase-5-readme`: `328756e`, `938cfd6`, `11b5b02`, `5375562` (plus this log entry).
- PR #40, on `docs/phase-5b-auth-design`: `9f1d271`.

Both are pushed and open, awaiting CI and merge. PR #38 (the SDK) is merged.

**Status:** Every build item in Phase 5 now exists and works. Its final check, a person other than the founder setting Custos up using only the README, is deliberately scheduled after the security work below, because that work changes the steps the README teaches.

**What shipped (PR #39):**

- **A README that takes a stranger from nothing to a revoked agent.** Step by step: install, start the services, register an agent, watch it be refused, grant it one tool, use it, cut it off, and check the signed record of everything that happened. It covers both Mac/Linux and Windows, with a troubleshooting table. Every command in it was actually run against the real system, not just written down.
- **Three real bugs, found by following the README exactly as a stranger would.** Automated tests hadn't caught any of them:
  - **The live dashboard never started.** Its start command pointed at a file that sets the server up but never switches it on.
  - **The one real tool connector, Stripe, had never worked against real Stripe.** Every request went to the wrong web address. The tests talked to a fake Stripe that happened to accept the wrong address.
  - **Every refusal printed a wall of programmer error text**, including the moment the whole demo is built around. It now prints one line, such as `denied: AGENT_REVOKED`.

  Each fix comes with a test that fails if the bug ever returns.

- **The command-line tool now runs on the developer library (SDK).** There's one implementation instead of two copies that could drift apart.

**What was found, and designed (PR #40):**

Walking through the product as a user surfaced two security gaps that matter before anyone uses Custos for real:

1. **Anyone with a copy of an agent's ID file can impersonate the agent.** The system checks that the ID card is genuine, but not that the person holding it is its owner.
2. **The administrative controls have no login.** Anyone who can reach the system could swap a stored tool password or grant themselves access.

The fix is written down as a formal decision record (ADR 0007) and a new phase in the build plan, Phase 5b:

- Each agent will hold its own secret key, and prove it has it whenever it asks for access. A copied ID file becomes useless.
- The company's Custos installation will sign every agent's ID card, like a passport office, so any verifier can confirm which organisation vouched for the agent. It works offline too, which is exactly what the next milestone (trust between two companies) needs.
- Administrators will need to log in, first with API keys, then with certificates (mTLS), then with company single sign-on.

One piece of groundwork was confirmed: Amazon's key-protection service (AWS KMS) supports the exact signature type Custos uses, so production keys can be locked in hardware-backed storage without changing any cryptography.

**Why it matters:** The MVP is fully built and documented. More importantly, this found and planned the fix for the gap a serious customer's security team would have found first. "A copied file lets you impersonate an agent" is the question a CISO asks in the first meeting. Custos will now have a designed, test-backed answer before that meeting happens.

**Next up:** Merge PRs #39 and #40. Then Phase 5b, step 1: a signing key for the identity service that survives restarts, so the upcoming "passport office" signatures stay valid.

---

## 2026-09-24 — Phase 5: the developer SDK

**Commits:** `a351289` (the SDK). Pushed to `origin/feat/phase-5-sdk`, open as PR #38. Not yet merged. Opening the PR is what starts CI, so the automated checks run there. The previous batch (Phase 4 + dashboard, PR #36) is now merged to `main`.

**Status:** Implemented and passing every check locally: lint, type checks, the full test suite, and the end-to-end tests against the real running services. CI results are pending on the PR.

**What this is:** Until now, the only way to use Custos was the command line: type `custos register`, copy an ID, type `custos grant`, and so on. That's fine for a demo but not for a developer building an AI agent, who wants to use Custos from inside their own code. The SDK is that: a small library a developer adds to their project. Registering an agent, giving it access to a tool, using the tool safely, and cutting the agent off each take one line of their own code.

**How it works:**

- A developer points the library at the three Custos services and gets four operations: **register** a new agent, **grant** it access to a tool, **connect** it to that tool and make calls, and **deprovision** it (cut it off everywhere).
- When the agent makes a call, the library gets a 60-second pass from the vault and immediately uses it. The agent never sees the real tool password (the vault uses it on the agent's behalf), and it never holds the pass longer than that one call.
- **A refusal is treated as an answer, not a crash.** If the agent isn't allowed to use a tool, or has been cut off, the developer gets a clear "no" with the reason: not permitted, revoked, or pass expired. This matters for a security product. If a refusal looked like an ordinary error, a developer's code could easily retry it or ignore it and quietly treat a revoked agent as a temporary glitch. As a distinct answer, it has to be handled deliberately.
- **It fails safe.** If the vault's reply is garbled or incomplete, the library refuses to go further rather than guessing. Nothing counts as "allowed" unless the vault clearly said so.
- The build plan named three operations. The fourth, **grant**, was added because Custos refuses access by default (since Phase 4). Without it, a developer using only the library could never get past the first call.

**Proof it works:** An automated test starts the real identity, vault, and revocation services and runs a whole agent lifecycle through the library alone. The new agent is refused before it's granted access, allowed after, still refused on a tool it wasn't granted, and then deprovisioned. Its very next call is refused in well under a second. A second test tampers with an agent's identity document and confirms the vault rejects it.

**Why it matters:** This is the step from "a system the founder can demonstrate" to "a product a developer can build on." Phase 5's goal is that someone who isn't the author can take Custos and make it work unassisted, and the SDK is the thing they'd actually use.

**Next up:** Merge PR #38 once CI is green. Then the last Phase 5 item: a README that gets a stranger from zero to a working agent, including the revocation moment. Tested by having someone other than the author follow it. That completes the MVP.

---

## 2026-09-24 — Phase 4 + dashboard pushed to a feature branch

**Commits:** `d0ed428` (Phase 4 authorization and audit), `51e8709` (live trust dashboard), `1cc8cf6` (docs split + orientation rule + pre-push gate). Pushed to `origin/feat/phase-4-and-5-partial`. Not merged to `main` — CI only runs on pull requests and on pushes to `main`, so opening a PR is what will put this work in front of the automated checks.

**Status:** Implemented and working, confirmed by both automated tests and by hand — literally starting the four real services, registering a real agent, and watching an allowed action succeed and a disallowed one get refused, in real time.

**What this is:** Phases 1–3 gave every agent an identity, took away its permanent keys, and proved a compromised agent can be cut off in under a second. What was still missing: nothing stopped an agent from asking to use _any_ tool it wanted — access was all-or-nothing once an agent proved who it was. Phase 4 adds the missing piece: deciding **what each agent is specifically allowed to do**, and keeping a tamper-evident record of every time it tried.

**How it works:**

- An operator can now grant a specific agent access to a specific tool — one command (`custos grant`), one entry in a simple list. No grant means no access: the system defaults to refusing, not allowing, exactly the posture you'd want from a security product.
- That check happens the moment an agent asks for temporary access to a tool, before it's ever handed a usable pass. An agent that was never granted Stripe access gets refused instantly and clearly — it never even gets close to touching the real tool.
- Every single attempt an agent makes — whether it succeeds or gets refused — is now written to a brand-new fourth service, the audit trail. Each entry records who did it, what they tried to do, what kind of data that tool touches, which rule decided the outcome, and whether it was allowed or denied. It's signed, the same way a revocation notice is signed, so it can't be quietly edited after the fact.
- Recording an action never slows down the actual request — the system fires off the audit entry in the background and moves on immediately, the same "don't wait around" principle that makes revocation fast.
- A new command, `custos audit-log`, pulls that trail for any agent and checks every single entry's signature itself, independently — the same "don't just trust the database, verify it" principle already used to check an agent's identity.
- **A genuine bug was caught by testing this against the real running services, not just inside the automated test suite.** The audit service's signing key was being regenerated every time the service restarted — completely normal for how every other service here already works — but that meant every historical audit entry would permanently stop verifying the moment the service restarted, which would have quietly broken the entire promise of the audit trail. The fix (borrowed directly from how the existing revocation notices already solve the identical problem) was to sign each entry fresh every time it's read back, rather than once when it's first written. Re-tested by hand — starting the service fresh with a brand-new key — to confirm old entries still check out.

**Why it matters:** This is the difference between "we can revoke a bad agent" and "we can prove, to someone who doesn't trust us, exactly what every agent was allowed to do and what it actually did." That second property is the whole basis of the compliance angle Custos is exploring — proving which agent, acting under whose authority, touched what — and it's the last piece the MVP core needed before Phase 5 turns this into something a stranger could pick up and run themselves.

**Next up:** Phase 5 — the developer-facing polish pass: a minimal SDK, a clean CLI, a visual moment for the revocation demo, and a README good enough that someone who isn't the author can complete the whole flow unassisted.

---

## 2026-09-10 — Phase 3: Revocation engine (shipped)

**Commits:** `b3b388f` — "feat: Phase 3 revocation engine - status list, signed tombstone push, deprovision"; two follow-up commits fixed CI issues unrelated to the feature itself (a known-vulnerable indirect dependency, and a third-party GitHub Action that had quietly moved to a newer, incompatible major version). Merged to `origin/main` via PR #28, and every automated check is green.

**Status:** Shipped and confirmed working by the real automated build, not just on one machine.

**What this is:** This is the headline feature — the reason Custos exists as a company. Phase 1 gave every agent a real identity. Phase 2 let an agent borrow temporary access to a tool instead of holding a permanent key. Phase 3 is what happens when an agent goes bad: one command, and that agent is locked out of every tool it was touching, in well under a second — and provably so, not just "trust us."

**How it works:**

- There's now a real "revocation service" — a fourth backend service alongside identity, vault, and (later) audit. When an agent is registered, this new service hands it a reserved slot in a public list that says, for every agent ever issued, whether it's still allowed to operate. That list is published as a small, digitally signed document anyone can fetch and check for themselves — a genuinely independent, third-party-verifiable record of who's been cut off, not just an internal database flag.
- Running `custos deprovision <agent-id>` does two things at once: it flips that agent's entry in the public list, and it immediately broadcasts a signed "this agent is revoked" notice directly to the vault — the same "push it out, don't wait to be asked" pattern used for a fire alarm rather than a manual headcount.
- The vault keeps a live, in-memory answer to "is this agent currently allowed?" — checked in microseconds on every single tool call, with no database lookup and no waiting. The moment a revocation notice arrives, that answer flips instantly for every call after it, including ones using a temporary access pass the agent obtained just seconds earlier.
- Each tool connector (Stripe, and the two internal stand-ins used for testing) also independently refuses a revoked agent on its own — so even a request that somehow bypassed the vault's own check still gets refused at the tool itself. Belt and suspenders.
- If the vault ever loses touch with the revocation service for too long, it doesn't quietly assume everything's fine — it starts refusing calls until it's heard from the control plane recently enough to trust its own answer. An outage fails safe, not open.
- Proven with a real automated test, not just described: an agent gets short-lived access to three different tools, actually uses all three successfully, then one `deprovision` command is issued — and all three tools reject that same agent, measured at well under one second, with the individual tool connectors also independently confirming the refusal. That's the literal thing this phase was built to demonstrate, running in an automated check every time the code changes.
- Along the way, the revocation list format itself needed a real decision: the original plan named a 2021 draft spec that has since been finalized and renamed by the W3C. Custos now implements the current, finished standard rather than the superseded draft — the sensible call for a brand-new product with no existing integrations to break by doing so.

**Why it matters:** This is the moment "trust layer for AI agents" stops being a claim and becomes something you can watch happen. It's also the clearest kind of demo there is — plug in an agent, watch it work, revoke it, watch it instantly stop. What it unblocks: Phase 4, which decides _what_ an agent is allowed to do in the first place (not just whether it exists) and builds the tamper-evident log of everything every agent has done.

**Next up:** Phase 4: fine-grained permissions per agent, and a signed audit trail.

---

## 2026-09-06 — Phase 2: Credentials & vault (dispossession)

**Commits:** `91f45f5` — "feat: Phase 2 credentials and vault - scoped tokens, dispossessed agents"; `a298905` — handover docs; `83a5161` — test-suite hardening; `20126a4` — the CI fix described below. All pushed to `origin/main`, and CI is green.

**What shipped:** Phase 1 gave every agent a real, checkable identity. Phase 2 is the step that makes Custos actually useful without being dangerous: agents can now ask to use a real third-party tool (Stripe, in test mode) and two stand-in tools, and get temporary, narrowly-scoped access — without the agent ever holding the real key to that tool. That's the core promise of the product: agents are dispossessed of the credentials they use.

**How it works:**

- There's now a real vault service. An operator stores a tool's real credential with it once (say, a Stripe test-mode key) — the vault encrypts it before saving it to the database, so even someone with direct database access can't read it back out. The plaintext key exists only briefly, in memory, at the exact moment it's needed.
- When a registered agent wants to use a tool, it doesn't get that stored key. Instead, it asks the vault for permission, presenting its own identity credential from Phase 1. The vault independently re-checks that credential is genuine (the same "don't trust, verify" pattern as Phase 1's `custos verify`), and if everything checks out, hands back a temporary access pass — good for 60 seconds, and usable for exactly one tool and one action, nothing broader.
- The agent uses that temporary pass to actually make the call. The vault checks the pass is genuine and not expired (all of that happens instantly, without touching the database), then — and only then — decrypts the real credential, makes the call to the tool on the agent's behalf, and hands back the result. The agent still never sees the real key.
- After 60 seconds, that pass simply stops working — proven with an automated test that requests a pass, uses it successfully, lets it expire, confirms the same pass is now rejected, and shows a freshly-requested pass works again. No real-time waiting was needed to prove this: time is simulated in the test, the same way a stopwatch can be fast-forwarded.
- Three tools are wired up: a real one (Stripe, test/sandbox mode — listing test customers) and two realistic stand-ins (a fake Slack and a fake internal database) that exist to prove the pattern isn't a one-off special case for Stripe.
- Beyond the automated tests, this was also smoke-tested for real: the actual identity and vault services were started as real processes, a real agent was registered through the command line, a tool credential was seeded into the vault, and a tool call was made through the full real stack — not just inside the test runner.
- Getting the automated build green again took a real fix, and the bug is worth recording because it was well disguised. The build had been failing for several commits — including one that changed nothing but documentation, which was the clue that the problem was not in the new code. Our build tool passes only an explicitly-approved list of settings down to the test step, and the database address was not on that list. So the step that prepares the database saw the correct address and worked, while the tests that follow silently fell back to a built-in default address. On a developer machine that default happens to be right, so everything passed locally; on the build server nothing is listening there, so every test that touched the database failed. The fix was to declare that setting explicitly. We confirmed it rather than assuming: pointing the tests at a deliberately dead address now fails exactly the tests that were failing on the server, where before the fix it wrongly passed.

**Why it matters:** This is the first moment Custos does something a company would actually deploy for a reason beyond "prove the crypto works" — an AI agent can now be given narrow, temporary access to a real paid tool instead of a permanent API key that, if leaked or misused, keeps working forever. What it unblocks: Phase 3, revocation — the headline demo of the whole project, where a compromised agent's access to every tool it's touching gets cut within about a second.

**Status:** Done. Verified locally (automated tests, full lint/typecheck/build, and a manual live run), pushed, and **confirmed green on GitHub's automated checks** as of `20126a4`.

**Next up:** Phase 3 — the revocation engine, the reason this project exists. One `custos deprovision` command should cut an actively-misbehaving agent off from every tool it's using, visibly, in about a second.

---

## 2026-08-24 — Phase 1: Identity core

**Commits:** `b8034fc` — "feat: Phase 1 identity core - per-agent registry, KMS-shaped signing, CLI"; `8097daf` — "fix: run pending migrations before the test job in CI". Both pushed to `origin/main`.

**What shipped:** Phase 0 proved the cryptography worked for one demo agent. Phase 1 turns that into a real system: every agent now gets its own identity, generated and stored for real, and anyone can independently check that identity without trusting the system that issued it.

**How it works:**

- There's now a real database-backed registry of agents. Register a new agent through the command line and the identity service generates it a fresh cryptographic keypair, builds it a standard identity document (a "DID document," at its own web address), issues it a signed digital credential, and stores all of that — not in a temporary in-memory demo anymore, in Postgres.
- The private half of that keypair — the part that must never leak — now goes through a small, swappable "key vault" interface rather than being passed around as a raw value in code. Today that interface is backed by an in-memory implementation (still never touches disk), but the interface itself is exactly what a real hardware/cloud key vault (AWS KMS) will plug into later without touching any of the surrounding code. This closes a shortcut that was explicitly flagged as temporary in Phase 0's code.
- `custos verify` is now a real, independent check: given a credential, it fetches the issuer's identity document itself, over the network, and checks the signature — it shares no internal state with whatever service issued the credential in the first place. That's the property that makes a credential actually trustworthy rather than just self-reported.
- Proven end-to-end with an automated test that does the whole thing for real: register an agent through the CLI, independently verify its credential (pass), then tamper with that credential after the fact and confirm verification now correctly rejects it.
- The first real push of this phase's CI run caught a genuine gap: the automated test environment's database started completely empty, and nothing was telling it to set up its tables before the tests ran against it — so every test that touched the database failed. Fixed by adding the missing setup step, verified locally by deliberately recreating that broken condition and confirming the fix resolves it, then pushed as a follow-up commit.

**Why it matters:** This is the difference between "the cryptography works in principle" and "every agent that shows up gets a real, durable, independently-checkable identity." Everything from here — issuing scoped access tokens (Phase 2), revoking a compromised agent in under a second (Phase 3), and proving what an agent did (Phase 4) — depends on agents having exactly this kind of real identity to hang off of.

**Status:** Done, verified locally, pushed, and confirmed green on GitHub's automated checks after the CI fix.

**Next up:** Phase 2 — credentials and the vault: agents stop existing only as identities and start being able to actually _do_ something, safely. The vault will hold real third-party tool credentials (GitHub, Stripe test mode) and hand agents short-lived, scoped access tokens instead of ever giving them the real keys.

---

## 2026-08-22 — Phase 0: Cryptographic identity primitives

**Commits:** `e4d9c7b` — "feat: close Phase 0 knowledge gap - Ed25519, did:web, and one signed VC"; `5ffce60` — "fix: use pnpm-compatible SBOM generator in release.yml". Both pushed to `origin/main`.

**What shipped:** The three pieces of cryptography Phase 0 exists to prove out: an agent can generate a digital identity, present it in a standard, machine-readable format, and have a document cryptographically signed and independently checked for authenticity — with a working demonstration of what happens when someone tampers with a signed document (it's caught).

**How it works:**

- An agent's identity starts as a cryptographic keypair — a private half that only the agent (or, later, a secure key vault acting on its behalf) ever uses to sign, and a public half anyone can use to check a signature. This uses the Ed25519 signature scheme, the same family of cryptography used in SSH and modern TLS.
- That public half gets published as a small standard document (a "DID document," did:web being one of the W3C's standard identity formats) at a well-known web address — `/.well-known/did.json` — the same pattern browsers use for TLS certificate validation. The `identity` service now serves one of these.
- On top of that, we can now issue a "Verifiable Credential" — a signed, standardized digital document (think: a digitally-signed ID card) — and hand it to anyone who can independently check, using only the published public key, that it's genuine and untampered. We deliberately used an existing, spec-conformant library for the underlying data-normalization step (the part of the W3C credential spec that's genuinely easy to get subtly wrong in a way that wouldn't show up until much later — see the architecture decision recorded in `docs/adr/0001-vc-proof-format.md`) rather than writing that piece from scratch.
- Every one of these checks is proven with an automated test that tries to break it: tamper with a signed credential and confirm it's rejected, sign with the wrong key and confirm it's rejected, feed in malformed data and confirm the system fails safely instead of crashing.
- Along the way, pushing this was also the first time the automated release pipeline actually ran (nothing had triggered it before). It failed — a tool it used to generate a security/compliance manifest didn't understand how this project manages its packages — and that's now fixed too, so the full pipeline runs clean end to end, not just the parts we'd tested before.

**Why it matters:** This is the actual cryptographic foundation the whole "cryptographic identity for agents" claim rests on — everything in Custos's pitch (revocation, scoped access, audit trails) depends on this working correctly first. It's now proven working end-to-end in code, not just designed on paper. What it unblocks: Phase 1, where this becomes a real per-agent identity service instead of a one-off demonstration.

**Status:** Done, verified locally, pushed, and confirmed green on GitHub's automated checks (lint, type-check, test, build, and release pipeline all passed).

**Next up:** Phase 1 — turn this from "the primitive works" into "every agent gets one": a real identity service that generates a keypair, DID, and signed credential per agent, backed by a proper key vault instead of an in-memory demo key, plus a registry to track which agents exist.

---

## 2026-08-19 — Phase 0: Scaffold

**Commit:** `6780167` — "chore: scaffold monorepo skeleton for Custos" — pushed to `origin/main`.

**What shipped:** The project skeleton. No product features yet — this is the foundation everything else gets built on: repo layout, build tooling, automated testing/CI, and a local development environment. Think of it as pouring the foundation and running utilities before framing the building.

**How it works:**

- The codebase is one repository ("monorepo") containing four backend services (`identity`, `vault`, `revocation`, `audit`) and a set of shared libraries they'll all depend on — a pure crypto/identity core, shared data contracts, a developer-facing SDK, per-tool connectors, logging, and config validation.
- Each of the four services currently does nothing but respond to a health check (`/health`) — they're empty shells proving the wiring works, not yet doing identity or credential logic.
- A local environment (Postgres database + Redis cache) starts with one command via Docker.
- Every push automatically runs linting, type-checking, and tests, and will block a merge if any fail. A weekly automated scan checks for security vulnerabilities in dependencies and leaked secrets.
- A pre-commit check on this machine already blocks obviously broken code before it's even committed.

**Why it matters:** Before writing any identity or security logic, we proved the team (and Claude) can reliably build, test, and ship code end-to-end. This is infrastructure investment, not a customer-facing milestone — nothing here can be demoed to a user yet.

**Status:** Done, verified locally, and pushed. Not yet deployed anywhere — this only runs on a developer machine so far.

**Next up:** Remaining Phase 0 work — cryptographic identity primitives (generating and verifying digital signatures for agents), a basic machine-readable identity document, and issuing/verifying one digital credential. This is the first real building block of "give every agent a cryptographic identity."
