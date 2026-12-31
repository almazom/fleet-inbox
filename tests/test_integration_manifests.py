"""Validation tests for the zero-dependency harness integration scaffolds."""

from __future__ import annotations

import json
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DSH_DIR = ROOT / "integrations" / "dsh-plugin"
CLAUDE_DIR = ROOT / "integrations" / "claude-code"
MCP_DIR = ROOT / "integrations" / "mcp"


class DshPluginManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads((DSH_DIR / "package.json").read_text(encoding="utf-8"))
        self.patch = (DSH_DIR / "cordis.patch.yml").read_text(encoding="utf-8")

    def test_manifest_is_valid_json_with_identity(self) -> None:
        self.assertEqual(self.manifest["name"], "fleet-inbox-dsh")
        self.assertEqual(self.manifest["version"], "0.1.0")
        self.assertEqual(self.manifest["license"], "MIT")

    def test_manifest_declares_bundle_patch(self) -> None:
        self.assertEqual(self.manifest["dsh"]["bundle"]["patch"], "./cordis.patch.yml")

    def test_manifest_has_no_runtime_dependencies_or_scripts(self) -> None:
        self.assertEqual(self.manifest.get("dependencies", {}), {})
        self.assertEqual(self.manifest.get("scripts", {}), {})

    def test_manifest_files_include_patch_locale_docs_and_icon(self) -> None:
        files = self.manifest["files"]
        self.assertIn("cordis.patch.yml", files)
        self.assertIn("locale/*.json", files)
        self.assertIn("docs", files)
        self.assertIn("icon.svg", files)

    def test_patch_inserts_dsh_mcp_client(self) -> None:
        self.assertIn("name: '@deepseek-ai/dsh-mcp-client'", self.patch)
        self.assertIn("id: fleet-inbox-mcp", self.patch)

    def test_patch_uses_stdio_transport(self) -> None:
        self.assertIn("transport: stdio", self.patch)
        self.assertIn("serverName: fleet-inbox", self.patch)

    def test_patch_uses_current_node_executable(self) -> None:
        self.assertIn("command: !!js process.execPath", self.patch)

    def test_patch_pins_sqlite_transport(self) -> None:
        self.assertIn("FLEET_INBOX_TRANSPORT: sqlite", self.patch)
        self.assertIn("failOnStartupError: true", self.patch)

    def test_locale_metadata_is_complete(self) -> None:
        locale = json.loads((DSH_DIR / "locale" / "en.json").read_text(encoding="utf-8"))
        self.assertTrue(locale["meta"]["title"])
        self.assertTrue(locale["meta"]["description"])
        self.assertTrue((DSH_DIR / locale["meta"]["detail"]).is_file())

    def test_icon_is_valid_svg(self) -> None:
        root = ET.parse(DSH_DIR / "icon.svg").getroot()
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")

    def test_readme_documents_install_verify_and_rollback(self) -> None:
        text = (DSH_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Install", text)
        self.assertIn("## Verify", text)
        self.assertIn("## Rollback", text)
        self.assertIn("mcp__fleet-inbox__inbox_status", text)


class ClaudeCodePluginManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.mcp = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))

    def test_plugin_manifest_is_valid(self) -> None:
        self.assertEqual(self.manifest["name"], "fleet-inbox")
        self.assertEqual(self.manifest["version"], "0.1.0")
        self.assertEqual(self.manifest["license"], "MIT")

    def test_plugin_manifest_has_description_and_keywords(self) -> None:
        self.assertTrue(self.manifest["description"])
        self.assertIn("mcp", self.manifest["keywords"])

    def test_mcp_config_has_fleet_inbox_server(self) -> None:
        self.assertIn("fleet-inbox", self.mcp["mcpServers"])

    def test_mcp_config_uses_node(self) -> None:
        server = self.mcp["mcpServers"]["fleet-inbox"]
        self.assertEqual(server["command"], "node")

    def test_mcp_config_uses_plugin_root(self) -> None:
        server = self.mcp["mcpServers"]["fleet-inbox"]
        self.assertEqual(server["args"], ["${CLAUDE_PLUGIN_ROOT}/mcp/fleet-inbox-mcp.mjs"])

    def test_mcp_config_pins_sqlite(self) -> None:
        server = self.mcp["mcpServers"]["fleet-inbox"]
        self.assertEqual(server["env"]["FLEET_INBOX_TRANSPORT"], "sqlite")

    def test_claude_readme_documents_install_and_fallback(self) -> None:
        text = (CLAUDE_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Install", text)
        self.assertIn("## Manual MCP fallback", text)
        self.assertIn("mcp__fleet-inbox__inbox_status", text)


class IntegrationDocsTests(unittest.TestCase):
    def test_mcp_guide_documents_protocol_and_tools(self) -> None:
        text = (MCP_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Protocol contract", text)
        self.assertIn("## Tools", text)
        self.assertIn("inbox_send", text)
        self.assertIn("inbox_status", text)

    def test_readme_harness_table_links_all_integrations(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Works With Every Agent Harness", text)
        self.assertIn("integrations/claude-code/README.md", text)
        self.assertIn("integrations/dsh-plugin/README.md", text)
        self.assertIn("integrations/mcp/README.md", text)

    def test_all_integration_doc_links_resolve(self) -> None:
        for doc in (DSH_DIR / "README.md", CLAUDE_DIR / "README.md", MCP_DIR / "README.md"):
            text = doc.read_text(encoding="utf-8")
            self.assertIn("LICENSE", text)


if __name__ == "__main__":
    unittest.main()
