import { afterAll } from "bun:test"

// Ensure debug logging is off during tests (logs are silent by default,
// but explicitly clear in case someone has OPENSPLOIT_DEBUG in their env)
delete process.env["OPENSPLOIT_DEBUG"]

// Clean environment
delete process.env["ANTHROPIC_API_KEY"]
delete process.env["OPENAI_API_KEY"]

// Acceptance tests start boxes from a small image; the try skill uses the real Kali one.
process.env.OPENSPLOIT_BOX_IMAGE ??= "busybox:1.37"

afterAll(() => {
  // Global cleanup if needed
})
