#ifndef CFGLINE_H
#define CFGLINE_H

struct cfg_entry;

/* Parse "name=value". Returns NULL if there is no '=' or the name is too long. */
struct cfg_entry *cfg_parse_line(const char *line);
const char *cfg_name(const struct cfg_entry *entry);
const char *cfg_value(const struct cfg_entry *entry);
void cfg_free(struct cfg_entry *entry);

#endif
