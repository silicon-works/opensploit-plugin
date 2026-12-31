// OpenSploit's agents. You choose the lead, and it starts the others, which work in the same box and share the record.
// Those are hidden, so OpenCode lists them nowhere: the context hook tells only a lead of them.
import base from "./prompts/base.txt" with { type: "text" }
import lead from "./prompts/lead.txt" with { type: "text" }
import operator from "./prompts/operator.txt" with { type: "text" }
import reporter from "./prompts/reporter.txt" with { type: "text" }
import validator from "./prompts/validator.txt" with { type: "text" }

/** The lead's id, which those of the agents it starts begin with. OpenCode shows it, capitalized, and not the name. */
export const AGENT = "openSploit"

const HELPERS = [
  { id: `${AGENT}-operator`, name: "Operator", prompt: operator, description: "carries out one part of the engagement, alongside you and other operators." },
  { id: `${AGENT}-validator`, name: "Validator", prompt: validator, description: "checks the record's claims again, with fresh commands that only read. For before a report, or when a claim must be sure." },
  { id: `${AGENT}-reporter`, name: "Reporter", prompt: reporter, description: "writes the engagement's report, /root/work/report.md, from the record." },
]

/** What a lead is told of the agents it can start, in the words V2 has for its own. */
export const LISTED = `\n\nAvailable subagents:\n${HELPERS.map(({ id, description }) => `- ${id}: ${description}`).join("\n")}`

export function agents(editor: any) {
  editor.update(AGENT, (agent: any) => {
    Object.assign(agent, { name: "OpenSploit", description: "Carries out an authorized security engagement from its own Kali box.", mode: "primary", system: `${base}\n${lead}` })
    // OpenCode's own sub-agents are told they write code, on this computer.
    agent.permissions.push({ action: "subagent", resource: "*", effect: "deny" }, { action: "subagent", resource: `${AGENT}-*`, effect: "allow" })
  })
  for (const { id, name, description, prompt } of HELPERS)
    editor.update(id, (agent: any) => Object.assign(agent, { name, description, mode: "subagent", hidden: true, system: `${base}\n${prompt}` }))
}

/** /report: has the lead get the record checked, then written up, with any wishes typed after it. */
export const report = (ctx: any) => ({
  name: "report",
  description: "check the findings again and write the report [wishes for it]",
  async execute(input: any) {
    const wishes = input.prompt.text.trim()
    await ctx.session.synthetic({
      sessionID: input.sessionID,
      description: `Report${wishes && `: ${wishes}`}`,
      text: `The user asked for the engagement's report${wishes && `, with these wishes: ${wishes}`}. Have ${AGENT}-validator check the record's claims, then ${AGENT}-reporter write the report. Then tell the user in short what it says, and that /download copies it to their computer.`,
      delivery: input.delivery,
    })
  },
})
