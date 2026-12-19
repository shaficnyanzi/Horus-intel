"""
Unit & Integration Tests for Local-First Ollama AI Analyst & Multi-Cloud/UI Integration.
Uses mocked HTTP calls and isolated temporary SQLite DBs so neither network nor Ollama daemon is required.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

import cloud_sentinel
from cti.database import CTIGraphDB
from cti.ecosystem import export_investigation_markdown
from cti.investigator import CTIInvestigator
from cti.llm_analyst import (
    OLLAMA_MODEL_ALIASES,
    _finalize_markdown_article,
    _invoke_local_first_prompt,
    _strip_thinking_tags,
    generate_llm_synthesis,
    generate_llm_synthesis_detailed,
    list_local_ollama_models,
    normalize_ollama_model_name,
    resolve_ollama_model,
)
from cti.web_ui import (
    CloudSentinelUIServer,
    _node_provider_group,
    build_graph_payload,
    render_interactive_html,
)


def _fake_http_response(status_code: int, payload: dict) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    resp.text = json.dumps(payload)
    return resp


class TestLocalOllamaLLM(unittest.TestCase):
    def _new_graph_db(self, tmpdir: str, name: str = "test_llm.db"):
        db_path = Path(tmpdir) / name
        base_db = cloud_sentinel.ThreatIntelDB(db_path=db_path)
        graph_db = CTIGraphDB(base_db.conn)
        return base_db, graph_db, db_path

    def test_01_alias_resolution_for_installed_models(self) -> None:
        self.assertEqual(
            normalize_ollama_model_name("foundation-sec"),
            "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
        )
        self.assertEqual(
            normalize_ollama_model_name("DeepHat"),
            "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
        )
        self.assertEqual(normalize_ollama_model_name("qwen3"), "qwen3:8b")
        self.assertEqual(
            resolve_ollama_model("foundation-sec"),
            OLLAMA_MODEL_ALIASES["foundation-sec"],
        )

        with patch.dict(os.environ, {"OLLAMA_MODEL": "deephat"}, clear=False):
            self.assertEqual(
                resolve_ollama_model(),
                "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
            )

    def test_02_auto_discovery_priority_via_api_tags(self) -> None:
        tags_all_three = _fake_http_response(
            200,
            {
                "models": [
                    {"name": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M"},
                    {"name": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M"},
                    {"name": "qwen3:8b"},
                ]
            },
        )
        with patch.dict(os.environ, {"OLLAMA_MODEL": ""}, clear=False):
            with patch("cti.llm_analyst.requests.get", return_value=tags_all_three):
                discovered = list_local_ollama_models()
                self.assertEqual(len(discovered), 3)
                # Priority prefers reliable chat models: qwen3:8b > DeepHat > foundation-sec
                self.assertEqual(resolve_ollama_model(), "qwen3:8b")

            tags_deephat_foundation = _fake_http_response(
                200,
                {
                    "models": [
                        {"name": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M"},
                        {"name": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M"},
                    ]
                },
            )
            with patch("cti.llm_analyst.requests.get", return_value=tags_deephat_foundation):
                self.assertEqual(
                    resolve_ollama_model(),
                    "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
                )

    def test_03_privacy_isolation_never_leaks_to_external_cloud_apis(self) -> None:
        posted_calls = []

        def fake_get(url, **kwargs):
            return _fake_http_response(
                200,
                {"models": [{"name": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M"}]},
            )

        def fake_post(url, **kwargs):
            posted_calls.append((url, kwargs))
            if url.endswith("/api/generate"):
                return _fake_http_response(
                    200,
                    {
                        "response": (
                            "AWS IAM role arn:aws:iam::123456789012:role/Admin "
                            "cross-account assumption confirmed."
                        )
                    },
                )
            raise AssertionError(f"Unexpected endpoint called: {url}")

        payload = {"2_entity_profile": {"canonical_name": "arn:aws:iam::123456789012:role/Admin"}}

        # Even if GEMINI_API_KEY and OPENAI_API_KEY are set, auto mode picks local Ollama only
        with patch.dict(
            os.environ,
            {
                "GEMINI_API_KEY": "secret-gemini-key",
                "OPENAI_API_KEY": "secret-openai-key",
                "OLLAMA_MODEL": "",
            },
            clear=False,
        ):
            with patch("cti.llm_analyst.requests.get", side_effect=fake_get), patch(
                "cti.llm_analyst.requests.post", side_effect=fake_post
            ):
                res = generate_llm_synthesis_detailed(payload)
                self.assertEqual(res["status"], "OK")
                self.assertEqual(res["provider"], "ollama")
                self.assertTrue(res["local_private"])
                self.assertEqual(
                    res["model"],
                    "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",
                )
                self.assertEqual(len(posted_calls), 1)
                self.assertTrue(posted_calls[0][0].endswith("/api/generate"))
                gen_body = posted_calls[0][1]["json"]
                self.assertTrue(gen_body["raw"])
                self.assertEqual(gen_body["options"]["num_predict"], 2500)
                self.assertIn("Target Entity: arn:aws:iam::123456789012:role/Admin", gen_body["prompt"])
                self.assertNotIn("<|start_header_id|>", gen_body["prompt"])

        # Explicit local Ollama model MUST fail closed on error and NEVER fall back to Gemini/OpenAI
        fail_urls = []

        def failing_post(url, **kwargs):
            fail_urls.append(url)
            if "/api/chat" in url:
                self.assertEqual(kwargs["json"]["options"]["num_predict"], 2500)
                return _fake_http_response(503, {"error": "model loading timeout"})
            raise AssertionError(f"Privacy leak! External endpoint called: {url}")

        with patch.dict(
            os.environ,
            {
                "GEMINI_API_KEY": "secret-gemini-key",
                "OPENAI_API_KEY": "secret-openai-key",
            },
            clear=False,
        ):
            with patch("cti.llm_analyst.requests.post", side_effect=failing_post):
                res_err = generate_llm_synthesis_detailed(payload, model="deephat")
                self.assertEqual(res_err["status"], "ERROR")
                self.assertEqual(res_err["provider"], "ollama")
                self.assertTrue(res_err["local_private"])
                self.assertIsNone(res_err["synthesis"])
                self.assertEqual(len(fail_urls), 1)

    def test_04_qwen3_think_tag_stripping_and_header_gemini_fallback(self) -> None:
        raw_qwen = (
            "<think>\nLet's carefully review AWS ARN evidence...\n</think>\n\n"
            "### Analytical Synthesis\nConfirmed Cobalt Strike C2 overlap."
        )
        self.assertEqual(
            _strip_thinking_tags(raw_qwen),
            "### Analytical Synthesis\nConfirmed Cobalt Strike C2 overlap.",
        )

        # Pre-filled template <think> produces unmatched closing `</think>` without opening tag
        raw_unmatched = (
            "Okay, let me review the graph relationships...\n"
            "</think>\n\n"
            "Confirmed APT29 uses Sliver and SUNBURST."
        )
        self.assertEqual(
            _strip_thinking_tags(raw_unmatched),
            "Confirmed APT29 uses Sliver and SUNBURST.",
        )

        # Unclosed <think> should yield explicit error instead of silent empty synthesis
        with patch(
            "cti.llm_analyst.requests.post",
            return_value=_fake_http_response(200, {"response": "<think>still reasoning without closing"}),
        ):
            res = generate_llm_synthesis_detailed(
                {"entity_profile": {"canonical_name": "203.0.113.5"}},
                model="qwen3",
            )
            self.assertEqual(res["status"], "ERROR")
            self.assertIn("<think>", res["error"])

        # Explicit provider="gemini" sends key in x-goog-api-key header, not URL
        captured_calls = []

        def gemini_post(url, **kwargs):
            captured_calls.append((url, kwargs))
            return _fake_http_response(
                200,
                {"candidates": [{"content": {"parts": [{"text": "Gemini synthesis ok."}]}}]},
            )

        with patch.dict(os.environ, {"GEMINI_API_KEY": "gem-test-123"}, clear=False):
            with patch("cti.llm_analyst.requests.post", side_effect=gemini_post):
                out = generate_llm_synthesis(
                    {"entity_profile": {"canonical_name": "APT29"}},
                    provider="gemini",
                )
                self.assertEqual(out, "Gemini synthesis ok.")
                url, kwargs = captured_calls[0]
                self.assertNotIn("key=", url)
                self.assertEqual(kwargs["headers"].get("x-goog-api-key"), "gem-test-123")
                self.assertEqual(kwargs["json"]["generationConfig"]["maxOutputTokens"], 2048)

    def test_05_investigator_markdown_and_webui_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp)
            try:
                actor_id, _ = gdb.upsert_entity(
                    entity_type="threat-actor",
                    canonical_name="APT-CloudTest",
                    sub_type="intrusion-set",
                    source_id="mitre-attack",
                )
                k8s_sa_id, _ = gdb.upsert_entity(
                    entity_type="identity",
                    canonical_name="k8s://prod-cluster/ns/payments/sa/checkout-sa",
                    sub_type="k8s-service-account",
                    provider="kubernetes",
                    source_id="wiz-rss",
                    attributes={"cluster": "prod-cluster", "namespace": "payments"},
                )
                gdb.upsert_relationship(
                    source_id=actor_id,
                    relationship_type="TARGETS",
                    target_id=k8s_sa_id,
                    evidence_source_id="wiz-rss",
                    epistemic_claim="REPORTED",
                    evidence_snippet="Observed targeting checkout-sa token",
                    evidence_grade=4,
                )

                # Verify K8s provider classification for UI filtering
                self.assertEqual(
                    _node_provider_group(
                        {"canonical_name": "k8s://prod-cluster/ns/payments/sa/checkout-sa"}
                    ),
                    "kubernetes",
                )
                self.assertEqual(
                    _node_provider_group({"canonical_name": "node", "provider": "kubernetes"}),
                    "kubernetes",
                )

                def fake_post(url, **kwargs):
                    return _fake_http_response(
                        200,
                        {
                            "response": (
                                "<think>Checking K8s SA</think>\n"
                                "Confirmed association between APT-CloudTest and checkout-sa."
                            )
                        },
                    )

                with patch("cti.llm_analyst.requests.post", side_effect=fake_post):
                    inv = CTIInvestigator(db=gdb)
                    assessment = inv.investigate(
                        "APT-CloudTest",
                        use_llm=True,
                        llm_model="qwen3",
                        live_enrich=False,
                    )

                self.assertIsNotNone(assessment)
                self.assertEqual(
                    assessment["ai_analytical_synthesis"],
                    "Confirmed association between APT-CloudTest and checkout-sa.",
                )
                meta = assessment["ai_analyst_metadata"]
                self.assertEqual(meta["status"], "OK")
                self.assertEqual(meta["provider"], "ollama")
                self.assertEqual(meta["model"], "qwen3:8b")
                self.assertTrue(meta["local_private"])

                # Rich panel shows model & Local Private Ollama badge
                rec_console = Console(record=True, width=120)
                inv.render_investigation_rich(assessment, rec_console)
                rich_text = rec_console.export_text()
                self.assertIn("OLLAMA: qwen3:8b", rich_text)
                self.assertIn("Local Private Ollama", rich_text)

                # Markdown report includes Section 16 with local privacy marker
                md = export_investigation_markdown(assessment)
                self.assertIn("## 16. AI Analytical Synthesis", md)
                self.assertIn("`OLLAMA:qwen3:8b`", md)
                self.assertIn("Local Private / Offline (Ollama)", md)
                self.assertIn("Confirmed association between APT-CloudTest", md)

                # Interactive HTML contains kubernetes provider filter & AI synthesis card renderer
                graph_payload = build_graph_payload(gdb, query="APT-CloudTest")
                html_out = render_interactive_html(graph_payload, assessment=assessment)
                self.assertIn('data-prov="kubernetes"', html_out)
                self.assertIn("AI Analytical Synthesis", html_out)
                self.assertIn("ai_analyst_metadata", html_out)
                self.assertIn("cloud-kubernetes", html_out)
            finally:
                base_db.close()

            # Verify /api/investigate accepts llm & llm_model query params cleanly
            srv = CloudSentinelUIServer(db_path, port=0, initial_target="APT-CloudTest")
            handler_cls = srv.create_handler()
            h = handler_cls.__new__(handler_cls)
            h.path = "/api/investigate?q=APT-CloudTest&llm=1&llm_model=qwen3"
            h.headers = {}
            h.rfile = io.BytesIO(b"")
            h.wfile = io.BytesIO()
            status_box = {"code": None}
            h.send_response = lambda c, m=None: status_box.__setitem__("code", int(c))
            h.send_header = lambda k, v: None
            h.end_headers = lambda: None

            with patch(
                "cti.llm_analyst.requests.post",
                return_value=_fake_http_response(
                    200,
                    {"response": "WebUI synthesis for APT-CloudTest."},
                ),
            ):
                h.do_GET()

            self.assertEqual(status_box["code"], 200)
            body = json.loads(h.wfile.getvalue().decode("utf-8"))
            self.assertEqual(body["assessment"]["ai_analyst_metadata"]["model"], "qwen3:8b")
            self.assertEqual(
                body["assessment"]["ai_analytical_synthesis"],
                "WebUI synthesis for APT-CloudTest.",
            )

    def test_06_cli_investigate_with_llm_model_deephat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_db, gdb, db_path = self._new_graph_db(tmp, "cli_llm.db")
            gdb.upsert_entity(
                entity_type="indicator",
                canonical_name="198.51.100.77",
                sub_type="ipv4-addr",
                source_id="threatbook-artex",
                attributes={"agentic_tool": "ARTEX"},
            )
            base_db.close()

            out_json = Path(tmp) / "dossier.json"
            used_models = []

            def fake_post(url, **kwargs):
                used_models.append(kwargs["json"]["model"])
                return _fake_http_response(
                    200,
                    {"response": "198.51.100.77 flagged in ThreatBook ARTEX feed."},
                )

            with patch("cti.llm_analyst.requests.post", side_effect=fake_post):
                rc = cloud_sentinel.main(
                    [
                        "investigate",
                        "198.51.100.77",
                        "--db",
                        str(db_path),
                        "--offline",
                        "--llm-model",
                        "deephat",
                        "--output",
                        str(out_json),
                    ]
                )

            self.assertEqual(rc, 0)
            self.assertEqual(
                used_models,
                ["hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M"],
            )
            saved = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["ai_analyst_metadata"]["model"],
                "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
            )
            self.assertTrue(saved["ai_analyst_metadata"]["local_private"])
            self.assertIn("ThreatBook ARTEX", saved["ai_analytical_synthesis"])

    def test_07_cli_run_and_sync_no_unbound_local_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "run_smoke.db"
            mock_collector_inst = MagicMock()
            mock_collector_inst.ingest_rss_feeds.return_value = (0, [])
            mock_collector_inst.ingest_cisa_kev.return_value = (0, [])
            mock_collector_inst.ingest_urlhaus_and_greynoise.return_value = (0, [])

            fake_graph_info = {
                "migration": {
                    "extended_reports": 0,
                    "threatfox_iocs": 0,
                    "agentic_ai_iocs": 0,
                }
            }

            with patch("cloud_sentinel.ThreatCollector", return_value=mock_collector_inst) as tc_cls, patch(
                "cloud_sentinel._bootstrap_and_correlate_graph",
                return_value=(MagicMock(), MagicMock(), MagicMock(), fake_graph_info),
            ), patch("cloud_sentinel.render_dashboard"):
                rc = cloud_sentinel.main(["run", "--db", str(db_path), "--offline"])

            self.assertEqual(rc, 0)
            tc_cls.assert_called_once()
            self.assertIsNotNone(tc_cls.call_args.kwargs.get("http_client"))

    def test_08_ungrounded_hallucination_fallback_and_rejection(self) -> None:
        apt29_payload = {
            "2_entity_profile": {"canonical_name": "APT29", "aliases": ["Midnight Blizzard"]},
            "4_malware_and_tools": [{"canonical_name": "SUNBURST"}],
        }
        hallucinated = (
            "Okay, so I need to explain how to arrange 4 colors.\n"
            "</think>\n\n"
            "**Final Answer**: Total arrangements = 9."
        )

        # Case A: Chat model returns off-topic hallucination -> retries `/api/generate` (raw=True, no special tokens)
        call_urls = []

        def chat_ungrounded_gen_ok(url, **kwargs):
            call_urls.append(url)
            if url.endswith("/api/chat"):
                self.assertEqual(kwargs["json"]["options"]["num_predict"], 2500)
                return _fake_http_response(200, {"message": {"content": hallucinated}})
            if url.endswith("/api/generate"):
                payload_json = kwargs["json"]
                self.assertTrue(payload_json["raw"])
                self.assertEqual(payload_json["options"]["num_predict"], 2500)
                self.assertNotIn("<|start_header_id|>", payload_json["prompt"])
                self.assertNotIn("<|end_of_text|>", payload_json["prompt"])
                self.assertTrue(
                    payload_json["prompt"].endswith(
                        "### (a) Analytical Synthesis\nBased on the verified evidence graph for APT29, "
                    )
                )
                return _fake_http_response(
                    200,
                    {"response": "APT29 (Midnight Blizzard) is linked to SUNBURST."},
                )
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("cti.llm_analyst.requests.post", side_effect=chat_ungrounded_gen_ok):
            res_ok = generate_llm_synthesis_detailed(apt29_payload, model="deephat")

        self.assertEqual(len(call_urls), 2)
        self.assertTrue(call_urls[0].endswith("/api/chat"))
        self.assertTrue(call_urls[1].endswith("/api/generate"))
        self.assertEqual(res_ok["status"], "OK")
        self.assertTrue(res_ok["synthesis"].startswith("### (a) Analytical Synthesis"))
        self.assertIn("APT29 (Midnight Blizzard) is linked to SUNBURST.", res_ok["synthesis"])

        # Case B: `foundation-sec` skips broken `/api/chat` Modelfile template and goes directly to `raw=True`
        fsec_urls = []

        def foundation_raw_ok(url, **kwargs):
            fsec_urls.append(url)
            self.assertTrue(url.endswith("/api/generate"))
            self.assertTrue(kwargs["json"]["raw"])
            return _fake_http_response(
                200,
                {"response": "APT29 relies on SUNBURST and Sliver tooling."},
            )

        with patch("cti.llm_analyst.requests.post", side_effect=foundation_raw_ok):
            res_fsec = generate_llm_synthesis_detailed(apt29_payload, model="foundation-sec")

        self.assertEqual(len(fsec_urls), 1)
        self.assertEqual(res_fsec["status"], "OK")
        self.assertIn("Based on the verified evidence graph for APT29, APT29 relies on SUNBURST", res_fsec["synthesis"])

        # Case C: Off-topic continuation on both endpoints is still rejected (completion_prefix cannot spoof grounding)
        def both_ungrounded(url, **kwargs):
            if url.endswith("/api/chat"):
                return _fake_http_response(200, {"message": {"content": hallucinated}})
            return _fake_http_response(200, {"response": hallucinated})

        with patch("cti.llm_analyst.requests.post", side_effect=both_ungrounded):
            res_err = generate_llm_synthesis_detailed(apt29_payload, model="foundation-sec")

        self.assertEqual(res_err["status"], "ERROR")
        self.assertIsNone(res_err["synthesis"])
        self.assertIn("off-topic/ungrounded response", res_err["error"])
        self.assertIn("APT29", res_err["error"])
        self.assertIn("--llm-model qwen3", res_err["error"])

    def test_09_markdown_fence_cleanup_and_auto_ollama_error_propagation(self) -> None:
        fenced_md = (
            "```markdown\n"
            "# CVE-2026-123890: VMware vCenter Authentication Bypass\n\n"
            "*PATCH IMMEDIATELY — Confirmed Active Exploitation (CISA KEV)*\n\n"
            "## What Happened\n\n"
            "Authentication bypass in VMware Directory Service.\n\n"
            "## Also on CVE Watch\n\n"
            "## Verified References\n\n"
            "- https://nvd.nist.gov/vuln/detail/CVE-2026-123890\n"
            "```\n"
        )
        finalized = _finalize_markdown_article(
            {
                "status": "OK",
                "provider": "ollama",
                "model": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
                "local_private": True,
                "synthesis": fenced_md,
            },
            fallback_title="Fallback CVE Title",
        )
        self.assertEqual(finalized["status"], "OK")
        self.assertEqual(
            finalized["headline"],
            "CVE-2026-123890: VMware vCenter Authentication Bypass",
        )
        self.assertTrue(finalized["markdown"].startswith("# CVE-2026-123890:"))
        self.assertNotIn("```", finalized["markdown"])
        self.assertNotIn("## Also on CVE Watch", finalized["markdown"])
        self.assertIn("## Verified References", finalized["markdown"])

        tags_deephat = _fake_http_response(
            200,
            {"models": [{"name": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M"}]},
        )
        timeout_err = {
            "status": "ERROR",
            "provider": "ollama",
            "model": "hf.co/mradermacher/DeepHat-V1-7B-GGUF:Q4_K_M",
            "local_private": True,
            "synthesis": None,
            "error": "HTTPConnectionPool(host='localhost', port=11434): Read timed out. (read timeout=180)",
        }
        with patch.dict(
            os.environ,
            {
                "CLOUDSENTINEL_LLM_PROVIDER": "auto",
                "OLLAMA_MODEL": "",
                "GEMINI_API_KEY": "",
                "OPENAI_API_KEY": "",
            },
            clear=False,
        ):
            with patch("cti.llm_analyst.requests.get", return_value=tags_deephat):
                with patch("cti.llm_analyst._call_ollama", return_value=timeout_err):
                    res = _invoke_local_first_prompt(
                        system_prompt="System prompt",
                        user_prompt="User prompt",
                        provider="auto",
                    )

        self.assertEqual(res["status"], "ERROR")
        self.assertEqual(res["provider"], "ollama")
        self.assertIn("Read timed out", res["error"])
        self.assertNotIn("No local Ollama models detected", res["error"])

    def test_10_utf8_prompt_serialization_preserves_emdash(self) -> None:
        captured_prompts = []

        def fake_post(url, **kwargs):
            captured_prompts.append(kwargs["json"]["messages"][1]["content"])
            return _fake_http_response(
                200,
                {"message": {"content": "APT29 — Verified UTF-8 synthesis."}},
            )

        payload = {
            "2_entity_profile": {
                "canonical_name": "APT29",
                "description": "Critical threat actor — telemetry check",
            }
        }
        with patch("cti.llm_analyst.requests.post", side_effect=fake_post):
            res = generate_llm_synthesis_detailed(payload, model="qwen3")

        self.assertEqual(res["status"], "OK")
        self.assertTrue(captured_prompts)
        self.assertIn("Critical threat actor — telemetry check", captured_prompts[0])
        self.assertNotIn("\\u2014", captured_prompts[0])


if __name__ == "__main__":
    unittest.main()
