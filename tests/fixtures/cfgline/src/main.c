#include <stdio.h>
#include <string.h>

#include "cfgline.h"

int main(int argc, char **argv)
{
  struct cfg_entry *entry;

  if(argc < 2 || !strcmp(argv[1], "--help")) {
    puts("usage: cfgline [--show-name] LINE");
    return 0;
  }
  entry = cfg_parse_line(argv[argc - 1]);
  if(!entry) {
    fputs("cfgline: not a valid line\n", stderr);
    return 1;
  }
  puts(strcmp(argv[1], "--show-name") ? cfg_value(entry) : cfg_name(entry));
  cfg_free(entry);
  return 0;
}
