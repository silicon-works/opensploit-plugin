# OpenSploit plugin

An OpenCode V2 plugin. Each engagement gets one Kali box (a Docker container), and the model works through `bash`, `send`, `record` and the wrapped file tools, behind the wall. The design is agreed in the Workstation spec and build plan: build to it, and ask before changing it.

## Commands

- Typecheck: `bun run typecheck`
- Tests: `bun test`, or one file: `bun test test/acceptance/<name>.test.ts`
- Use it for real: the `try` skill, driving OpenCode by hand in its TUI

## Writing code

- Less code is better. Before adding code, look for something to delete or reuse, and say what each change adds and removes.
- Write the plainest code that does the job. No options, layers, helpers or abstractions that nothing needs yet; code used once stays inline.
- Deliver what was asked, at the scope intended. If a request looks wrong, say so in a sentence, then do it as asked.
- Touch only what the task needs, in the style of the code around it. Remove what your change left unused; mention other dead code rather than deleting it.
- Read the code you change, and V2's source for any API you call, before writing against it.
- Handle failures that can really happen (Docker, the network, the disk). Skip guards for cases that can't.
- Design for strong models. Free models are only for smoke tests: judge the plugin's behavior apart from the model's quality, and never work around a weak model's mistakes.
- Security paths fail closed: the wall, the permission hooks, the file-tool wrap and host access. When unsure there, block or ask.
- Comments say why, not what. No commented-out code. No new dependency without asking.

## Tests

- Few tests, all acceptance tests: each runs OpenCode with the plugin, a scripted model and a real box, and checks what a user would see. No unit tests.
- A test exists to guard a promise: the wall, host access asking under auto-accept, a broken wrap failing closed, the proof check, the box lifecycle.
- Nothing outside this computer is ever a target. Tests name outside addresses only as text: `curl` in them connects to a closed port in the box, and a run with a real model goes through the lab's VPN, which drops everything but the lab's traffic.
- Never weaken a test or hard-code a value to get it passing. If a test is wrong, say so.

## Working loop

Build in large batches of several pieces, so each batch gets one design talk, one review round and one diff for the user. Jobs that stand alone, like deleting old code or drafting prompts, go to subagents in their own worktrees while the core is written here.

For each batch:

1. Write the change.
2. Review the diff with `/simplify`, then `/code-review`, and fix what they find.
3. Run the tests, then drive OpenCode by hand with the `try` skill: type tasks, answer its prompts, watch the screen.
4. Fix what you saw and go round again. After three rounds on the same problem, stop and ask.
5. Report what changed, the net lines added and removed, what you ran and what it showed, and anything you could not check. Don't commit or push: the user reviews the diff first.
