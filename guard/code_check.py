"""Check 1: is the code in the browser the code that was approved?

Anything not in the original is refused. The guard does not judge whether a change
looks harmful, because the attacker writes the change to look harmless.
"""
import difflib
from html.parser import HTMLParser


def check_code(observed, original):
    """Return a list of problems. An empty list means everything matched."""
    problems = []
    if observed.origin != original.origin:
        problems.append({"text": f"The page came from {observed.origin}, not {original.origin}"})
    for path, contents in observed.files:
        if path not in original.files:
            problems.append({"text": f"{path} is not part of the original", "added": _lines(contents)})
        elif contents != original.files[path]:
            problems.append(_difference(path, original.files[path], contents))
    if "/index.html" not in [path for path, _ in observed.files]:
        problems.append({"text": "The page itself was never seen loading"})

    approved = {data.decode() for path, data in original.files.items() if path.endswith(".js")}
    approved |= _inline_scripts(original.files.get("/index.html", b"").decode())
    reported = {path for path, contents in observed.files if contents != original.files.get(path)}
    for path, source in observed.scripts:
        if source not in approved and path not in reported - {"/index.html"}:
            problems.append({"text": "Code ran in the page that is not in any approved file", "added": _lines(source)})
    problems += [{"text": text} for text in observed.extras]
    return problems


def _lines(contents):
    text = contents.decode(errors="replace") if isinstance(contents, bytes) else contents
    return text.splitlines()


def _difference(path, before, after):
    changes = [line for line in difflib.ndiff(_lines(before), _lines(after)) if line[:2] in ("+ ", "- ")]
    return {"text": f"{path} does not match the original",
            "added": [line[2:] for line in changes if line[0] == "+"],
            "removed": [line[2:] for line in changes if line[0] == "-"]}


def _inline_scripts(html):
    found = set()

    class Finder(HTMLParser):
        inside = False

        def handle_starttag(self, tag, attrs):
            self.inside = tag == "script" and "src" not in dict(attrs)

        def handle_data(self, data):
            if self.inside:
                found.add(data)

        def handle_endtag(self, tag):
            self.inside = False

    Finder(convert_charrefs=False).feed(html)
    return found
