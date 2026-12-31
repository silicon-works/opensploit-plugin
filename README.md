# OpenSploit

An open-source offensive security agent for [OpenCode](https://opencode.ai). It works from its own Kali Linux box, keeps to the targets you name, and backs every claim with a line of real command output.

**Use it only on systems you own or have written permission to test.**

## Install

You need [OpenCode](https://opencode.ai) 2.6 or later and [Docker](https://docs.docker.com/get-started/get-docker/).

```bash
opencode plugin add opensploit
```

Linux is supported. macOS and Windows run through Docker Desktop and are in beta.

## Your first engagement

1. Open OpenCode in an empty folder and choose the **OpenSploit** agent with `Tab`.
2. If your targets are behind a VPN, give it the VPN file: `/vpn ~/lab.ovpn`. OpenVPN and WireGuard files both work.
3. Name your target: `The target is 10.10.11.5. Find a way in.`

The first engagement downloads the box: 1.4 GB, 5.6 GB on disk.

Your first message sets the scope, and OpenCode's sidebar shows it, with a tick for each claim the agent has proven, and a second one once it is checked again. The agent asks you before a command reaches any other private address, or scans or attacks a public one.

| Command | What it does |
| --- | --- |
| `/scope` | Show the scope, or set it: `/scope 10.10.11.0/24 *.example.com !10.10.11.9`. What has a `!` is off limits, and `/scope !` clears that list |
| `/vpn` | Show the VPN file, or set it |
| `/browser` | Watch the agent's browser, or use it yourself, as for a login or a CAPTCHA |
| `/report` | Have the findings checked again and the report written. Add wishes: `/report in German` |
| `/download` | Copy the report, files, command log and a timeline of every command into your project folder |
| `/ultrasploit` | Have the agent work on without asking you questions. The word in a message does the same |

## How it works

- **One box per engagement.** Each session gets its own Kali container. Any Kali tool works, and missing ones install themselves on first use. The agent runs commands there, types into listeners and shells, and edits files, all in the box. It asks before it touches a file on your computer, every time.
- **The wall.** The box can reach the internet, for installs and reading. It reaches a private network, or scans and attacks anything, only within your scope or with your approval. What you put off limits is refused. Passwords, keys and flags the agent finds go only to the scope.
- **The record.** Every agent in an engagement shares one record of hosts, services, attempts, credentials and findings. A claim counts as proven only when it quotes a line that a command really printed, checked against the command's log. The rest is marked unproven.
- **Three helpers.** The agent can start operators, which take on parts of the work side by side, a validator, which checks claims again with its own commands, and a reporter, which writes the report from the record.

## Models

OpenSploit uses whichever model you use in OpenCode, and it is built for strong ones. We test it with Claude Sonnet. Some model makers limit security work, even when it is authorized, so a model may refuse part of a job: see the rules of [Anthropic](https://support.claude.com/en/articles/14604842-cyber-verification-program) and [OpenAI](https://help.openai.com/en/articles/20001258), or your own provider's.

## Settings

It works without any. To set a VPN file for every engagement, or to share your computer's network with the box, add options to the plugin in your `opencode.jsonc`:

```jsonc
{
  "plugins": [
    {
      "package": "opensploit",
      "options": {
        "vpn": "~/lab.ovpn", // the VPN file engagements start with
        "network": "host", // Linux only: use this computer's network and VPN instead of one in the box
      },
    },
  ],
}
```

## Know before you start

- **Deleting a session deletes its engagement**, box and files included. Run `/download` first. `docker volume prune -a` deletes the files of engagements whose box is stopped.
- **The wall keeps a model in scope, not a determined one out.** It reads the commands the agent types, not the scripts it runs, and it tells a scan from a download by the program's name.
- **Your model's provider sees the work**: your messages, and the output of the commands. The box itself downloads tools from Kali's servers. OpenSploit sends nothing to us.
- **Host mode shares your network.** The box can then reach services on your computer's loopback and listen on all of its interfaces, and a firewall on your computer may block callbacks to the box. The VPN in the box avoids all of this.
- **Reports need reading.** A quoted line proves that a command printed it, not that the conclusion is right.

## Coming from `@opensploit/core`

This is a rewrite for OpenCode 2, under a new package name so that nothing breaks for you: `@opensploit/core` stays published for OpenCode 1.

- One Kali box replaces the separate tool containers, the MCP servers and the tool registry.
- The record replaces the engagement state, and `/download` replaces the session folder in `/tmp`.
- The browser in the box, with `/browser`, replaces headed mode.
- Three helpers replace the ten phase agents, and `/report` starts two of them.
- Ultrasploit is still there, without the rainbow: OpenCode 2 has no way to colour what you type.
- The memory of past solves, the trajectory log and the terminal logo are gone.

To move over, remove `@opensploit/core` from your configuration and install `opensploit`.

## Development

```bash
bun install
bun run typecheck
bun test # needs Docker and OpenCode
```

The tests run OpenCode with a scripted model and a real box. `bun test/try.ts` opens OpenCode against a toy lab on your computer.

## License

MIT. Made by [Silicon Works Ltd](https://opensploit.ai). Built on [OpenCode](https://opencode.ai) and [Kali Linux](https://www.kali.org), and not affiliated with either.
