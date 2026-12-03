import re
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "apps" / "identity" / "static" / "sqsy" / "sqsy.css"
JS = ROOT / "apps" / "identity" / "static" / "sqsy" / "sqsy.js"


def theme_block(css, name):
    match = re.search(rf':root\[data-theme="{name}"\] \{{(.*?)\}}', css, re.DOTALL)
    return match.group(1) if match else ""


class LightThemeTests(SimpleTestCase):
    def test_css_defines_classic_theme(self):
        block = theme_block(CSS.read_text(), "classic")
        self.assertIn("--bg: #f4f5f7;", block)
        # Text on white needs the deep inks, which clear 4.5:1.
        self.assertIn("--rose-ink: #8c4059;", block)
        self.assertIn("--sky-ink: #285c82;", block)

    def test_paper_keeps_its_values(self):
        block = theme_block(CSS.read_text(), "light")
        self.assertIn("--bg: #ede8bb;", block)

    def test_js_offers_classic(self):
        self.assertIn("'classic'", JS.read_text())

    def test_every_first_paint_allow_list_includes_classic(self):
        templates = list((ROOT / "templates").rglob("*.html"))
        found = False
        for template in templates:
            text = template.read_text()
            if "sqsy-theme" not in text:
                continue
            found = True
            self.assertIn(
                "['dark', 'classic', 'light', 'river', 'ink']", text, template
            )
        self.assertTrue(found)
