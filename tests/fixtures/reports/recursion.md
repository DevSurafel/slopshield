# Uncontrolled recursion in TemplateParser.parse_group

Deeply nested brackets make tinytmpl 0.3.0 raise RecursionError, so one small template takes down
the worker that renders it.

`TemplateParser.parse_group()` in `tinytmpl/parser.py` calls itself for every `[` with no limit.

## Reproduction

```python
import tinytmpl

tinytmpl.render_template("[" * 100000)
```
