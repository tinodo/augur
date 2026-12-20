from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "docs/site/index.html"
SECURITY_OVERVIEW = ROOT / "docs/security/overview.md"
THEME_SCRIPT = """<script>
  (() => {
    const param = new URLSearchParams(window.location.search).get("scoutTheme");
    const theme =
      param || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  })();
</script>"""


class SiteParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.fragment_links: list[str] = []
        self.remote_resources: list[str] = []

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"] or "")
        if tag == "a" and (values.get("href") or "").startswith("#"):
            self.fragment_links.append((values.get("href") or "")[1:])
        if tag in {"img", "iframe", "source", "video", "audio"}:
            self.remote_resources.append(values.get("src") or "")
        if tag == "script" and values.get("src"):
            self.remote_resources.append(values["src"] or "")
        if tag == "link" and values.get("href"):
            self.remote_resources.append(values["href"] or "")


class AugurDocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = SITE.read_text(encoding="utf-8")
        cls.parser = SiteParser()
        cls.parser.feed(cls.text)

    def test_site_is_present_and_not_linked(self) -> None:
        self.assertTrue(SITE.is_file())
        self.assertFalse(SITE.is_symlink())
        self.assertIn("<title>Augur | Reviewable Azure monitoring automation</title>", self.text)
        self.assertIn('name="description"', self.text)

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

    def test_theme_contract_is_exact_and_component_colors_are_variables(self) -> None:
        self.assertIn(THEME_SCRIPT, self.text)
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
            self.assertIn(variable, self.text)
        component_css = re.sub(
            r":root\s*\{.*?\}|html\[data-theme=\"dark\"\]\s*\{.*?\}",
            "",
            self.text,
            flags=re.DOTALL,
        )
        self.assertNotRegex(
            component_css,
            r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(",
        )
        self.assertIn(
            '"Segoe UI", Aptos, Calibri, -apple-system, BlinkMacSystemFont, sans-serif',
            " ".join(self.text.split()),
        )

    def test_site_is_self_contained_with_valid_fragment_links(self) -> None:
        self.assertEqual(self.parser.remote_resources, [])
        self.assertNotRegex(
            self.text,
            r"\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource",
        )
        missing = sorted(set(self.parser.fragment_links) - self.parser.ids)
        self.assertEqual(missing, [])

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
