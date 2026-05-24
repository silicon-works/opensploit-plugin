/**
 * Rainbow post-processor for "ultrasploit" text.
 *
 * Scans the terminal render buffer for occurrences of "ultrasploit"
 * (case-insensitive) and paints each letter with its rainbow color.
 * Same colors as the fat fork's extmark-based implementation.
 *
 * Uses api.renderer.addPostProcessFn() — runs after every frame render.
 */

// Rainbow palette: 11 letters, 11 colors — 0-255 RGBA channels.
// @opentui/core 0.2.x encodes fg/bg as Uint16Array (low byte = 0-255 value);
// 0.1.x used Float32Array (0-1). Values are the hex colors as 0-255 ints.
const RAINBOW: Array<{ r: number; g: number; b: number; a: number }> = [
  { r: 255, g: 107, b: 107, a: 255 }, // u - #ff6b6b coral red
  { r: 255, g: 169, b: 77, a: 255 },  // l - #ffa94d orange
  { r: 255, g: 212, b: 59, a: 255 },  // t - #ffd43b gold
  { r: 169, g: 227, b: 75, a: 255 },  // r - #a9e34b lime green
  { r: 105, g: 219, b: 124, a: 255 }, // a - #69db7c mint
  { r: 56, g: 217, b: 169, a: 255 },  // s - #38d9a9 teal
  { r: 77, g: 171, b: 247, a: 255 },  // p - #4dabf7 cyan
  { r: 116, g: 143, b: 252, a: 255 }, // l - #748ffc blue
  { r: 151, g: 117, b: 250, a: 255 }, // o - #9775fa purple
  { r: 218, g: 119, b: 242, a: 255 }, // i - #da77f2 violet
  { r: 247, g: 131, b: 172, a: 255 }, // t - #f783ac pink
]

// "ultrasploit" as char codes (lowercase)
const TARGET = "ultrasploit"
const TARGET_CODES = Array.from(TARGET, (c) => c.charCodeAt(0))
const TARGET_UPPER = Array.from(TARGET.toUpperCase(), (c) => c.charCodeAt(0))
const TARGET_LEN = TARGET.length

type RenderBuffer = {
  width: number
  height: number
  buffers: {
    // @opentui/core 0.2.x: char = per-cell codepoints; fg/bg = Uint16Array,
    // 4 channels per cell, low byte = 0-255 color value.
    char: Uint32Array
    fg: Uint16Array
    bg: Uint16Array
  }
}

/**
 * Post-process function that colors "ultrasploit" occurrences with rainbow.
 * Register via api.renderer.addPostProcessFn(ultrasploitPostProcess)
 */
export function createUltrasploitPostProcess() {
  return (buffer: RenderBuffer, _delta: number) => {
    const { width, height } = buffer
    const { char, fg } = buffer.buffers
    const total = width * height

    // Scan for "ultrasploit" sequences in the character buffer
    for (let i = 0; i <= total - TARGET_LEN; i++) {
      // Check if we have a match (case-insensitive)
      let match = true
      for (let j = 0; j < TARGET_LEN; j++) {
        const c = char[i + j]
        if (c !== TARGET_CODES[j] && c !== TARGET_UPPER[j]) {
          match = false
          break
        }
      }

      if (match) {
        // Paint each character with its rainbow color
        for (let j = 0; j < TARGET_LEN; j++) {
          const slot = (i + j) * 4
          const color = RAINBOW[j]
          fg[slot] = color.r
          fg[slot + 1] = color.g
          fg[slot + 2] = color.b
          fg[slot + 3] = color.a
        }
        // Skip past this match
        i += TARGET_LEN - 1
      }
    }
  }
}
