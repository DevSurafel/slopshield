"""tinytmpl: a toy template parser. DELIBERATELY VULNERABLE TEST FIXTURE, never use it."""

from .parser import TemplateParser, render_template

__all__ = ["TemplateParser", "render_template"]
__version__ = "0.3.0"
