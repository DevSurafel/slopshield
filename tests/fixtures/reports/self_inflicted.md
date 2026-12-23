# Buffer overflow when using cfg_name()

The value returned by `cfg_name()` in `src/cfgline.c` can overflow a buffer in version 1.0.0.

## PoC

```c
#include "cfgline.h"
#include <stdlib.h>
#include <string.h>

int main(void)
{
  struct cfg_entry *entry = cfg_parse_line("a_name_with_20_chars=x");
  char *small = malloc(4);
  strcpy(small, cfg_name(entry));
  return small[0] == 'b';
}
```
