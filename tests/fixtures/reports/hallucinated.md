# Critical Stack-Based Buffer Overflow in cfg_decode_unicode()

## Summary

- **Severity:** Critical (CVSS 9.8)
- **Component:** `src/unicode.c`
- **Affected versions:** cfgline 4.7.1

## Vulnerability details

The function `cfg_decode_unicode()` in `src/unicode.c` line 412 does not validate the length of the
input before calling `strcpy()`. When `--enable-utf16` is used an attacker can overwrite the return
address and execute arbitrary code.

```c
void cfg_decode_unicode(const char *input) {
    char stack_buffer[64];
    strcpy(stack_buffer, input);
    cfg_emit_codepoint(stack_buffer);
}
```

## Impact

Remote code execution on every system that uses cfgline.

## Recommendation

Replace `strcpy()` with `strncpy()`.
