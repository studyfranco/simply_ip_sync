"""Validate shipped HTML, CSS, SVG and JavaScript without launching a browser."""
from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET


class StrictAssetParser(HTMLParser):
    def __init__(self, root: Path) -> None:
        super().__init__(convert_charrefs=True)
        self.root = root
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "style":
            self.errors.append("Inline <style> violates CSP")
        if tag == "script" and not attr_map.get("src"):
            self.errors.append("Inline <script> violates CSP")
        for key, value in attrs:
            k = key.lower()
            if k.startswith("on") or k == "style":
                self.errors.append(f"Inline handler or style attribute: {key}")
            if k in ("href", "src") and value and value.startswith("static/"):
                candidate = (self.root / value).resolve()
                static_root = (self.root / "static").resolve()
                if not candidate.is_relative_to(static_root) or not candidate.is_file():
                    self.errors.append(f"Missing or unsafe local asset: {value}")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    static = root / "static"

    html = (static / "index.html").read_text(encoding="utf-8")
    parser = StrictAssetParser(root)
    parser.feed(html)
    parser.close()
    if parser.errors:
        raise ValueError("; ".join(parser.errors))

    css = (static / "style.css").read_text(encoding="utf-8")
    for marker in (".identity-pill", "#383e45", "#565b63", "min(2400px, 96vw)"):
        if marker not in css:
            raise ValueError(f"Missing Breeze Dark token/layout marker: {marker}")
    if re.search(r"\.container\b[^}]*\btransform\s*:", css):
        raise ValueError("Container transforms break fixed dialogs")
    if css.count("{") != css.count("}"):
        raise ValueError("Unbalanced braces in static/style.css")

    for svg_path in sorted(static.rglob("*.svg")):
        ET.fromstring(svg_path.read_text(encoding="utf-8"))

    node = shutil.which("node")
    if not node:
        raise ValueError("node binary is required to syntax-check static/*.js")
    for js_path in sorted(static.rglob("*.js")):
        subprocess.run([node, "--check", str(js_path)], check=True)

    print("check_web.py OK (HTML, CSS, SVG, JS)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
