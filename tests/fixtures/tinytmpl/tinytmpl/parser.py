"""Parses {name} placeholders and nested [groups]."""


class TemplateParser:
    def __init__(self, text):
        self.text = text
        self.position = 0

    def parse_group(self):
        """Parse until the matching bracket. Recurses once per nesting level, without a limit."""
        parts = []
        while self.position < len(self.text):
            char = self.text[self.position]
            self.position += 1
            if char == "[":
                parts.append(self.parse_group())
            elif char == "]":
                break
            else:
                parts.append(char)
        return parts


def flatten(parts):
    return "".join(flatten(p) if isinstance(p, list) else p for p in parts)


def render_template(text, **values):
    rendered = flatten(TemplateParser(text).parse_group())
    for name, value in values.items():
        rendered = rendered.replace("{" + name + "}", str(value))
    return rendered
