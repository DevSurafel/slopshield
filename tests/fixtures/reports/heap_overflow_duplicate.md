**Title:** cfgline: memory corruption when the key is too long

The key of a configuration line is written to a small heap allocation and nobody checks how long it
is, so `cfg_parse_line` in `src/cfgline.c` writes past the end of the heap buffer (heap overflow).

Affected version: 1.1.0

Steps to reproduce:

```console
$ make
$ ./cfgline AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=x
```
