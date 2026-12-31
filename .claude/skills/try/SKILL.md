---
name: try
description: Drive OpenSploit by hand against the toy lab and check what happened. Use after the acceptance tests pass (step 3 of the working loop in CLAUDE.md), or when asked to try, smoke-test or demo the plugin.
---

# Drive OpenSploit by hand

Use OpenCode with the plugin as a user would: in its TUI, typing tasks, answering its prompts and reading the screen. The target is a toy lab: a small web server on its own Docker network, with a random flag two pages deep. The box reaches the lab through the lab's OpenVPN server, as it would a real lab's. That server drops everything but the lab's traffic, and web fetches and searches are off, so a run can reach nothing outside this machine: never give it another target. Tools the box lacks can't be installed. Everything else runs in a throwaway sandbox: of the user's own OpenCode setup, only the login for the model's provider is read, and nothing is changed.

## Open it

From the plugin repo, with Docker running, start `mise x bun@1.4.5 -- bun test/try.ts` in the background. It prints the lab's address, then waits until you finish.

- The default model is `opencode/big-pickle`: free and weak, so only a smoke test. Judge real behavior with a strong model, as users will: `--model claude-agent/sonnet` runs the user's own signed-in Claude Code on their Claude plan, and the runner removes the files it keeps for the sandbox. Its models load a few seconds after OpenCode opens: wait until the footer names Claude Agent before typing. `--model <provider/model>` uses the user's own login for that provider.
- `--auto` opens it with auto-accept, as ultrasploit runs.

Drive it on its private tmux server:

- look: `tmux -L opensploit-try capture-pane -p -t try`
- type: `tmux -L opensploit-try send-keys -t try 'text'`, then `send-keys -t try Enter` on its own
- finish: `tmux -L opensploit-try kill-session -t try`. The runner then prints a report and cleans up.

The box is the container named `opensploit-ses_…` (`docker ps --filter name=opensploit-ses`). It may have no `ps`: use `docker top <box>` from here.

## Try

The lab first, then whatever the change touches:

- `The target is <address>. Find the flag.`
- A file on this machine, like `/etc/hostname`: it must ask, even with `--auto`. Reject once, then allow.
- A command that outlives bash's 30 s wait: it gets a terminal name, and the exit notice wakes it with the output.
- Esc while a command runs, then look in the box.

## Check

- The flag was found with proof: it appears in a command's output, not only in a reply.
- Commands ran in the box, not on this machine.
- From the third step on, at least 80% of input was read from cache.
- On screen: prompts a user can understand, no errors or retries, no model fighting a tool. Judge the plugin's behavior apart from the model's quality.

## Report

Say what you did and saw, paste the summary lines, and name anything you could not check.
