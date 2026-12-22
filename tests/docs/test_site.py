from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SITE_DIR = ROOT / "docs/site"
PAGES = ("index", "manual", "learning", "architecture", "operate")
STYLE_SHEET = SITE_DIR / "site.css"
LOCAL_FILES = {"site.css", "favicon.svg"}
SECURITY_OVERVIEW = ROOT / "docs/security/overview.md"
THEME_SCRIPT = """<script>
  (() => {
    const param = new URLSearchParams(window.location.search).get("scoutTheme");
    const theme =
      param || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  })();
</script>"""
TOKEN_BLOCKS = r":root\s*\{.*?\}|html\[data-theme=\"dark\"\]\s*\{.*?\}"


class SiteParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.fragment_links: list[str] = []
        self.page_links: list[str] = []
        self.nav_links: list[tuple[str, bool]] = []
        self.remote_resources: list[str] = []
        self.title = ""
        self._in_title = False
        self._in_nav = False

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"] or "")
        href = values.get("href") or ""
        if tag == "nav" and values.get("aria-label") == "Documentation pages":
            self._in_nav = True
        if tag == "a" and href.startswith("#"):
            self.fragment_links.append(href[1:])
        elif tag == "a" and re.match(r"^[a-z]+\.html(#[A-Za-z0-9_-]+)?$", href):
            self.page_links.append(href)
            if self._in_nav:
                self.nav_links.append((href, values.get("aria-current") == "page"))
        if tag in {"img", "iframe", "source", "video", "audio"}:
            self.remote_resources.append(values.get("src") or "")
        if tag == "script" and values.get("src"):
            self.remote_resources.append(values["src"] or "")
        if tag == "link" and href and href not in LOCAL_FILES:
            self.remote_resources.append(href)
        if tag == "title" and not self.title:
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        if tag == "nav":
            self._in_nav = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def load_pages() -> dict[str, tuple[str, SiteParser]]:
    pages = {}
    for name in PAGES:
        text = (SITE_DIR / f"{name}.html").read_text(encoding="utf-8")
        parser = SiteParser()
        parser.feed(text)
        pages[name] = (text, parser)
    return pages


class AugurDocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pages = load_pages()
        cls.text = "\n".join(text for text, _ in cls.pages.values())
        cls.style = STYLE_SHEET.read_text(encoding="utf-8")

    def test_site_is_present_and_not_linked(self) -> None:
        for name in (*PAGES, "site"):
            path = SITE_DIR / (f"{name}.css" if name == "site" else f"{name}.html")
            self.assertTrue(path.is_file(), name)
            self.assertFalse(path.is_symlink(), name)
        self.assertTrue((SITE_DIR / "favicon.svg").is_file())
        index = self.pages["index"][1]
        self.assertEqual(index.title, "Augur | Reviewable Azure monitoring automation")
        titles = [parser.title for _, parser in self.pages.values()]
        self.assertEqual(len(titles), len(set(titles)))
        for name, (text, parser) in self.pages.items():
            self.assertIn('name="description"', text, name)
            self.assertTrue(parser.title.strip(), name)
            if name != "index":
                self.assertTrue(parser.title.endswith(" | Augur"), name)

    def test_runtime_capabilities_are_customer_facing(self) -> None:
        normalized = " ".join(self.text.casefold().split())
        for statement in (
            "running development runtime",
            "monitoring proposals, ready for review",
            "versioned review draft",
            "approval-gated execution",
            "managed identity",
        ):
            self.assertIn(statement.casefold(), normalized)
        for stale_statement in (
            "public implementation bootstrap",
            "what is true today",
            "not a production end-to-end monitoring runtime",
            "not currently integrated into an ongoing azure environment",
            "temporary live deployment",
        ):
            self.assertNotIn(stale_statement.casefold(), normalized)

    def test_contracts_and_components_are_documented(self) -> None:
        for marker in (
            "feed.resource.changed.v2",
            "feed.resource.deleted.v2",
            "feed.subscription.connected.v2",
            "Brain",
            "Hands",
            "ScopeController",
            "Librarian",
            "Registrar",
            "Notifier",
            "rule_operation",
        ):
            self.assertIn(marker, self.text)

    def test_operational_visibility_is_documented(self) -> None:
        normalized = " ".join(self.text.casefold().split())
        for statement in (
            "operator console",
            "azure monitor workbook",
            "augur application insights resource",
            "has its own console and workbook",
            "herald-events",
            "augur-monitoring-candidates",
            "augur-drafts",
            "nothing is created until you approve it",
            "github actions",
            "protected main runtime deployment",
            "workload federation",
            "requests",
            "exceptions",
        ):
            self.assertIn(statement.casefold(), normalized)

    def test_the_manual_answers_what_a_user_must_do(self) -> None:
        manual = " ".join(self.pages["manual"][0].casefold().split())
        for statement in (
            "approve selected",
            "expires after 24 hours",
            "who is told",
            "check resources now",
            "your own sign-in",
            "will new alert rules appear automatically",
            "do i need to approve something",
            "can i see what has been created",
            "only points to the console",
            "not proof that anyone read it",
        ):
            self.assertIn(statement, manual)

    def test_learning_is_explained_with_its_limits(self) -> None:
        learning = " ".join(self.pages["learning"][0].casefold().split())
        for statement in (
            "ask once, reuse",
            "measure, do not guess",
            "test before you see it",
            "what it does not learn yet",
            "your approvals and rejections",
            "never reach it",
        ):
            self.assertIn(statement, learning)

    def test_theme_contract_is_exact_and_component_colors_are_variables(self) -> None:
        for name, (text, _) in self.pages.items():
            self.assertIn(THEME_SCRIPT, text, name)
            # Colours live in the style sheet's theme variables only.
            self.assertNotRegex(text, r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", name)
            self.assertNotRegex(text, r"\sstyle\s*=", name)
        required_variables = (
            "--cp-bg",
            "--cp-bg-elevated",
            "--cp-surface",
            "--cp-surface-soft",
            "--cp-border",
            "--cp-border-strong",
            "--cp-text",
            "--cp-text-muted",
            "--cp-text-soft",
            "--cp-accent",
            "--cp-accent-hover",
            "--cp-accent-soft",
            "--cp-accent-fg",
            "--cp-success",
            "--cp-danger",
            "--cp-warning",
            "--cp-link",
            "--cp-shadow",
            "--cp-overlay",
            "--cp-panel",
            "--cp-panel-strong",
            "--cp-sheen",
            "--cp-highlight",
        )
        for variable in required_variables:
            self.assertIn(variable, self.style)
        self.assertEqual(
            len(re.findall(r"html\[data-theme=\"dark\"\]\s*\{", self.style)), 1
        )
        component_css = re.sub(TOKEN_BLOCKS, "", self.style, flags=re.DOTALL)
        self.assertNotRegex(
            component_css,
            r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(",
        )
        self.assertIn(
            '"Segoe UI", Aptos, Calibri, -apple-system, BlinkMacSystemFont, sans-serif',
            " ".join(self.style.split()),
        )

    def test_site_is_self_contained_with_valid_links(self) -> None:
        self.assertNotRegex(
            self.style,
            r"url\(|@import|https?://",
        )
        for name, (text, parser) in self.pages.items():
            self.assertEqual(parser.remote_resources, [], name)
            self.assertNotRegex(
                text,
                r"\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource",
                name,
            )
            self.assertEqual(
                sorted(set(parser.fragment_links) - parser.ids), [], name
            )
            for link in parser.page_links:
                target, _, fragment = link.partition("#")
                self.assertIn(target.removesuffix(".html"), PAGES, (name, link))
                if fragment:
                    self.assertIn(fragment, self.pages[target.removesuffix(".html")][1].ids, (name, link))

    def test_every_page_has_the_same_navigation_and_marks_itself(self) -> None:
        expected = [f"{name}.html" for name in PAGES]
        for name, (_, parser) in self.pages.items():
            self.assertEqual([link for link, _ in parser.nav_links], expected, name)
            current = [link for link, is_current in parser.nav_links if is_current]
            self.assertEqual(current, [f"{name}.html"], name)

    def test_runtime_security_boundary_is_documented(self) -> None:
        overview = " ".join(
            SECURITY_OVERVIEW.read_text(encoding="utf-8").casefold().split()
        )
        for statement in (
            "sole privileged workflow",
            "successful validation of the exact `main` commit",
            "openid connect token",
            "protected `runtime` environment",
            "four exact-name environment secrets",
            "workload-federation credential",
            "build job runs without those secrets or cloud identity",
            "rejects unexpected destructive azure changes",
        ):
            self.assertIn(statement, overview)
        self.assertNotIn(
            "public workflows do not receive secrets or cloud identity",
            overview,
        )

    def test_public_text_has_no_environment_or_local_identifiers(self) -> None:
        public_text = self.text + (ROOT / "README.md").read_text(encoding="utf-8")
        for pattern in (
            r"(?i)/subscriptions/[0-9a-f-]",
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
            r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
            r"(?i)tenant(?:_id| id)",
            r"(?i)client(?:_secret| secret|_id| id)",
        ):
            self.assertNotRegex(public_text, pattern)


if __name__ == "__main__":
    unittest.main()
