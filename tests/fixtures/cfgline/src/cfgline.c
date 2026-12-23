/* cfgline: a tiny key=value parser. DELIBERATELY VULNERABLE TEST FIXTURE, never use it. */
#include "cfgline.h"

#include <stdlib.h>
#include <string.h>

#define CFG_NAME_MAX 32

struct cfg_entry {
  char *name;
  char *value;
};

static char *copy_range(const char *start, size_t length)
{
  char *out = malloc(length + 1);
  if(!out)
    return NULL;
  memcpy(out, start, length);
  out[length] = '\0';
  return out;
}

struct cfg_entry *cfg_parse_line(const char *line)
{
  const char *eq = strchr(line, '=');
  struct cfg_entry *entry;
  size_t length;

  if(!eq)
    return NULL;
  length = (size_t)(eq - line);
  if(length >= CFG_NAME_MAX)
    return NULL;
  entry = calloc(1, sizeof(*entry));
  if(!entry)
    return NULL;
  entry->name = malloc(CFG_NAME_MAX);
  if(!entry->name) {
    free(entry);
    return NULL;
  }
  memcpy(entry->name, line, length);
  entry->name[length] = '\0';
  entry->value = copy_range(eq + 1, strlen(eq + 1));
  return entry;
}

const char *cfg_name(const struct cfg_entry *entry)
{
  return entry->name;
}

const char *cfg_value(const struct cfg_entry *entry)
{
  return entry->value;
}

void cfg_free(struct cfg_entry *entry)
{
  if(!entry)
    return;
  free(entry->name);
  free(entry->value);
  free(entry);
}
