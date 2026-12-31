/** @jsxImportSource @opentui/solid */
// The engagement in OpenCode's sidebar: its scope, how much is open, and each claim, with a tick once it is proven and a
// second once it is re-verified. The plugin's other half keeps this in the metadata of the lead's session, which
// OpenCode's screen follows.
import { For, Show } from "solid-js"

export default {
  id: "opensploit",
  setup(context: any) {
    const { data, theme } = context
    context.ui.slot({
      append: "sidebar.content",
      render: (props: { sessionID: string }) => {
        const panel = () => data.session.get(data.session.root(props.sessionID))?.metadata?.opensploitPanel
        return (
          <Show when={panel()}>
            <box>
              <text fg={theme.text.base}>
                <b>Engagement</b>
              </text>
              <For each={panel().about}>{(line: string) => <text fg={theme.text.muted}>{line}</text>}</For>
              <For each={panel().claims}>
                {(claim: { ticks: number; text: string }) => (
                  <text fg={claim.ticks ? theme.text.feedback.success.base : theme.text.muted}>
                    {"✓".repeat(claim.ticks) || "?"} {claim.text}
                  </text>
                )}
              </For>
            </box>
          </Show>
        )
      },
    })
  },
}
