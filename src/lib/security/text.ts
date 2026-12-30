export function stripControlChars(value: string, replacement = ''): string {
  let output = ''
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) {
      if (replacement) output += replacement
    } else {
      output += value[index]
    }
  }
  return output
}
