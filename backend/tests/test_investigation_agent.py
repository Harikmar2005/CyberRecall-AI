"""Automated tests covering AI Investigation Agent Scenarios A-E, safety gates, and LLM config."""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace
from typing import Any

import httpx
from fastapi.testclient import TestClient

from app.api.routes.investigations import get_llm_client
from app.api.routes.memory import get_memory_service
from app.core.config import Settings
from app.main import app
from app.services.hindsight_memory import HindsightMemoryService
from app.services.llm_provider import ConfigurableLLMClient


class StatefulFakeHindsightClient:
    """In-memory mock of the hindsight-client SDK preserving bank cyberrecall-soc across requests."""

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.banks_created: list[str] = []
        self.documents: dict[tuple[str, str], dict[str, Any]] = {}
        self.recall_queries: list[str] = []

    async def aget_version(self) -> Any:
        if not self.available:
            raise ConnectionError("Hindsight server unreachable")
        return SimpleNamespace(
            api_version="1.3.2",
            features=["retain", "recall", "reflect"],
        )

    async def acreate_bank(self, *, bank_id: str, **_kwargs: Any) -> Any:
        if not self.available:
            raise ConnectionError("Hindsight server unreachable")
        self.banks_created.append(bank_id)
        return SimpleNamespace(bank_id=bank_id)

    async def aretain(
        self,
        *,
        bank_id: str,
        content: str,
        timestamp: datetime | None = None,
        context: str | None = None,
        document_id: str | None = None,
        metadata: dict[str, str] | None = None,
        tags: list[str] | None = None,
        update_mode: str = "append",
    ) -> Any:
        if not self.available:
            raise ConnectionError("Hindsight server unreachable")
        doc_key = (bank_id, document_id or f"doc-{len(self.documents) + 1}")
        self.documents[doc_key] = {
            "id": f"mem-{len(self.documents) + 1}",
            "document_id": doc_key[1],
            "content": content,
            "context": context or "",
            "metadata": metadata or {},
            "tags": tags or [],
            "timestamp": timestamp.isoformat() if timestamp else None,
            "update_mode": update_mode,
        }
        return SimpleNamespace(
            success=True,
            bank_id=bank_id,
            items_count=1,
            operation_id=f"op-{len(self.documents)}",
        )

    async def arecall(
        self,
        *,
        bank_id: str,
        query: str,
        **_kwargs: Any,
    ) -> Any:
        if not self.available:
            raise ConnectionError("Hindsight server unreachable")
        self.recall_queries.append(query)
        results: list[Any] = []
        q_lower = query.lower()
        for (b_id, _doc_id), doc in self.documents.items():
            if b_id != bank_id:
                continue
            if (
                "ssh" in q_lower
                or "brute" in q_lower
                or "22" in q_lower
                or "auth" in q_lower
                or "4625" in q_lower
                or "401" in q_lower
                or "http" in q_lower
            ):
                results.append(
                    SimpleNamespace(
                        id=doc["id"],
                        text=doc["content"],
                        type="experience",
                        context=doc["context"],
                        document_id=doc["document_id"],
                        occurred_start=doc.get("timestamp"),
                        occurred_end=None,
                        mentioned_at=None,
                        tags=doc["tags"],
                        metadata=doc["metadata"],
                        scores={"final": 0.91, "semantic": 0.89},
                        entities=["ssh", "port:22"],
                    )
                )
        return SimpleNamespace(results=results)

    async def areflect(self, *, bank_id: str, query: str, **_kwargs: Any) -> Any:
        if not self.available:
            raise ConnectionError("Hindsight server unreachable")
        docs = [d for (b, _), d in self.documents.items() if b == bank_id]
        if not docs:
            return SimpleNamespace(
                text="No prior validated SOC incidents in bank.",
                based_on=[],
            )
        return SimpleNamespace(
            text=f"Historical bank contains {len(docs)} validated incident(s), including SSH brute-force containment.",
            based_on=[
                SimpleNamespace(
                    id=d["id"],
                    text=d["content"][:200],
                    type="experience",
                    context=d["context"],
                )
                for d in docs
            ],
        )

    async def aclose(self) -> None:
        return None


def _build_llm_payload(*, with_history: bool, memory_id: str | None = None) -> dict[str, Any]:
    comparisons = []
    recommendations = [
        {
            "title": "Verify SSH authorized_keys and session history for targeted accounts",
            "category": "investigation",
            "description": "Audit /home/*/.ssh/authorized_keys and active sshd sessions on bastion host.",
            "rationale": "Multiple failed authentication attempts followed by accepted login require verifying session integrity.",
            "source": "historical_memory" if with_history else "log_detection",
            "historical_basis": "Prior SSH brute-force case confirmed password auth bypass risk." if with_history else None,
            "requires_analyst_approval": True,
            "is_disruptive": False,
            "reuses_historical_step": with_history,
        },
        {
            "title": "Block offending source IP at perimeter firewall",
            "category": "containment",
            "description": "Apply temporary perimeter firewall drop rule for offending source IP.",
            "rationale": "Stops ongoing brute-force traffic while analyst investigates.",
            "source": "historical_memory" if with_history else "current_evidence",
            "historical_basis": "Blocking offending IP and disabling PasswordAuthentication succeeded in prior case." if with_history else None,
            "requires_analyst_approval": False,  # Intentionally false to test server safety enforcement!
            "is_disruptive": False,
            "reuses_historical_step": with_history,
        },
    ]
    if with_history and memory_id:
        comparisons.append(
            {
                "memory_id": memory_id,
                "relevance_explanation": "Both incidents involve repeated SSH authentication failures targeting port 22 from external IPs.",
                "shared_indicators": ["port:22", "ssh_brute_force"],
                "unique_differences": ["Current incident uses new external IP 198.51.100.99 and targets svc_deploy rather than root."],
                "historical_root_cause": "Password authentication enabled on internet-facing bastion host.",
                "historical_remediation": "Disabled SSH password auth and blocked source IP.",
                "historical_outcome": "successful",
            }
        )

    return {
        "executive_summary": (
            "SSH brute-force attack observed against bastion host with evidence from sshd auth logs."
            + (" Prior Hindsight investigation provides validated containment steps." if with_history else "")
        ),
        "attack_category": "ssh_brute_force",
        "patterns_and_relationships": [
            "Burst of failed SSH logins followed by accepted authentication from the same IP."
        ],
        "confirmed_evidence": [
            {
                "statement": "Multiple failed SSH password attempts followed by successful login observed in sshd logs.",
                "evidence_refs": ["detection:SSH_BRUTE_FORCE", "event:1"],
            }
        ],
        "ai_hypotheses": [
            {
                "statement": "Attacker may have obtained svc_backup credentials from an external leak.",
                "evidence_refs": ["inference"],
            }
        ],
        "investigation_steps": [
            "Inspect normalized sshd timeline for failed and accepted logins.",
            "Review source IP reputation and target account privileges.",
        ],
        "proposed_root_cause": "Exposed SSH password authentication on internet-facing bastion host.",
        "confidence_level": "high",
        "confidence_score": 0.88,
        "confidence_explanation": "Deterministic SSH_BRUTE_FORCE and FAILED_LOGINS_FOLLOWED_BY_SUCCESS rules triggered on timestamped log lines.",
        "uncertainty_notes": ["Process execution telemetry from the host is not included in uploaded sshd logs."],
        "historical_comparisons": comparisons,
        "recommendations": recommendations,
    }


def _mock_gemini_transport(*, fail_first: bool = False) -> httpx.MockTransport:
    calls = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        assert request.headers.get("x-goog-api-key") == "test-secret-key"
        if fail_first and calls["count"] == 1:
            return httpx.Response(503, json={"error": "transient overload"})

        body = json.loads(request.content.decode("utf-8"))
        user_text = body["contents"][0]["parts"][0]["text"]
        # Check if Hindsight memory items were injected into prompt
        has_mem = '"memory_id": "mem-' in user_text
        mem_id = None
        if has_mem:
            for line in user_text.splitlines():
                if '"memory_id":' in line:
                    mem_id = line.split('"memory_id":')[1].strip().strip('", ')
                    break
        payload = _build_llm_payload(with_history=has_mem, memory_id=mem_id)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(payload)}]}}
                ]
            },
        )

    return httpx.MockTransport(_handler)


def _mock_openai_transport() -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer test-openai-key"
        payload = _build_llm_payload(with_history=False)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": json.dumps(payload)}}
                ]
            },
        )

    return httpx.MockTransport(_handler)


def _settings(*, hindsight_enabled: bool = True, provider: str = "gemini") -> Settings:
    return Settings(
        hindsight_enabled=hindsight_enabled,
        hindsight_api_url="http://hindsight.local:8888" if hindsight_enabled else "",
        hindsight_api_key="test-hs-key",
        hindsight_bank_id="cyberrecall-soc",
        llm_provider=provider,
        llm_model="gemini-4-hydrogen" if provider == "gemini" else "gpt-4o-mini",
        llm_api_key="test-secret-key" if provider == "gemini" else "test-openai-key",
        llm_retry_base_delay_seconds=0.01,
    )


def test_scenarios_a_b_d_end_to_end_with_hindsight_learning(client: TestClient) -> None:
    fake_hs = StatefulFakeHindsightClient(available=True)
    settings = _settings(hindsight_enabled=True)
    mem_svc = HindsightMemoryService(settings, client_factory=lambda _s: fake_hs)
    llm_client = ConfigurableLLMClient(settings, transport=_mock_gemini_transport(fail_first=True))

    app.dependency_overrides[get_memory_service] = lambda: mem_svc
    app.dependency_overrides[get_llm_client] = lambda: llm_client

    # --- Scenario A: First SSH brute-force incident ---
    inc1 = client.post(
        "/api/incidents",
        json={
            "title": "SSH Brute Force on Bastion-01",
            "description": "Multiple failed SSH logins from 198.51.100.44",
            "severity": "high",
            "status": "open",
            "source": "SIEM",
        },
    ).json()

    ssh_logs_1 = "\n".join(
        [
            "2026-12-17T02:00:01Z bastion-01 sshd[101]: Failed password for root from 198.51.100.44 port 51001 ssh2",
            "2026-12-17T02:00:05Z bastion-01 sshd[102]: Failed password for invalid user admin from 198.51.100.44 port 51002 ssh2",
            "2026-12-17T02:00:09Z bastion-01 sshd[103]: Failed password for root from 198.51.100.44 port 51003 ssh2",
            "2026-12-17T02:00:13Z bastion-01 sshd[104]: Failed password for root from 198.51.100.44 port 51004 ssh2",
            "2026-12-17T02:00:25Z bastion-01 sshd[105]: Accepted password for root from 198.51.100.44 port 51005 ssh2",
        ]
    )

    inv1_resp = client.post(
        f"/api/investigations/incidents/{inc1['id']}/start",
        json={"raw_logs": ssh_logs_1, "log_format": "ssh_auth", "use_hindsight_memory": True},
    )
    assert inv1_resp.status_code == 201
    wf1 = inv1_resp.json()
    assert wf1["memory_status"] == "none_found"
    assert wf1["used_historical_memory"] is False
    assert wf1["llm_provider"] == "gemini"
    assert wf1["llm_model"] == "gemini-4-hydrogen"
    assert wf1["duration_ms"] >= 1
    assert len(wf1["detections"]) >= 2

    # Scenario D check 1: Before validation, confirmed_findings is empty while ai_hypotheses are separate
    assert wf1["analyst_validated"] is False
    assert wf1["confirmed_findings"] == []
    assert len(wf1["ai_hypotheses"]) == 1

    # Scenario D check 2: Disruptive containment action MUST require analyst approval even if LLM returned false
    containment_recs = [r for r in wf1["recommendations"] if r["category"] == "containment"]
    assert containment_recs and containment_recs[0]["requires_analyst_approval"] is True
    assert containment_recs[0]["is_disruptive"] is True

    # Validate Scenario A and retain in Hindsight (cyberrecall-soc)
    val_resp = client.post(
        f"/api/investigations/{wf1['id']}/validate",
        json={
            "attack_category": "ssh_brute_force",
            "root_cause": "Password authentication enabled on internet-facing bastion-01.",
            "confirmed_findings": ["198.51.100.44 executed SSH brute-force and logged in as root."],
            "remediation_performed": "Blocked 198.51.100.44 and disabled SSH PasswordAuthentication.",
            "remediation_outcome": "successful",
            "disruptive_actions_approved": True,
            "retain_in_memory": True,
        },
    )
    assert val_resp.status_code == 200
    val_body = val_resp.json()
    assert val_body["investigation"]["analyst_validated"] is True
    assert val_body["memory_retention"]["retained"] is True
    assert val_body["memory_retention"]["bank_id"] == "cyberrecall-soc"
    # Confirm AI hypothesis was NOT copied into confirmed_findings or retained content
    retained_doc = next(iter(fake_hs.documents.values()))
    assert "external leak" not in retained_doc["content"]
    assert "Password authentication enabled" in retained_doc["content"]

    # --- Scenario B: Second similar SSH incident recalls Scenario A ---
    inc2 = client.post(
        "/api/incidents",
        json={
            "title": "SSH Brute Force on Bastion-02",
            "description": "High-rate SSH failures from 198.51.100.99 targeting svc_deploy",
            "severity": "high",
            "status": "open",
            "source": "SIEM",
        },
    ).json()

    ssh_logs_2 = "\n".join(
        [
            "2026-12-17T05:00:01Z bastion-02 sshd[201]: Failed password for svc_deploy from 198.51.100.99 port 52001 ssh2",
            "2026-12-17T05:00:05Z bastion-02 sshd[202]: Failed password for svc_deploy from 198.51.100.99 port 52002 ssh2",
            "2026-12-17T05:00:09Z bastion-02 sshd[203]: Failed password for svc_deploy from 198.51.100.99 port 52003 ssh2",
            "2026-12-17T05:00:13Z bastion-02 sshd[204]: Failed password for svc_deploy from 198.51.100.99 port 52004 ssh2",
        ]
    )

    inv2_resp = client.post(
        f"/api/investigations/incidents/{inc2['id']}/start",
        json={"raw_logs": ssh_logs_2, "log_format": "ssh_auth", "use_hindsight_memory": True},
    )
    assert inv2_resp.status_code == 201
    wf2 = inv2_resp.json()
    assert wf2["used_historical_memory"] is True
    assert wf2["memory_status"] == "used"
    assert wf2["historical_memories_retrieved"] == 1
    assert wf2["steps_reused_from_history"] >= 1
    assert len(wf2["historical_matches"]) == 1
    assert "unique_differences" in wf2["historical_matches"][0]
    assert wf2["historical_matches"][0]["historical_outcome"] == "successful"

    # Verify report & memories sub-endpoints
    report_resp = client.get(f"/api/investigations/{wf2['id']}/report")
    assert report_resp.status_code == 200
    assert report_resp.json()["used_historical_memory"] is True
    mem_resp = client.get(f"/api/investigations/{wf2['id']}/memories")
    assert mem_resp.status_code == 200
    assert len(mem_resp.json()) == 1


def test_scenario_c_hindsight_unavailable_graceful_degradation(client: TestClient) -> None:
    unavailable_hs = StatefulFakeHindsightClient(available=False)
    settings = _settings(hindsight_enabled=True)
    mem_svc = HindsightMemoryService(settings, client_factory=lambda _s: unavailable_hs)
    llm_client = ConfigurableLLMClient(settings, transport=_mock_gemini_transport())

    app.dependency_overrides[get_memory_service] = lambda: mem_svc
    app.dependency_overrides[get_llm_client] = lambda: llm_client

    inc = client.post(
        "/api/incidents",
        json={
            "title": "SSH Probe During Memory Outage",
            "description": "Failed SSH logins from 203.0.113.10",
            "severity": "medium",
            "status": "open",
            "source": "SIEM",
        },
    ).json()

    resp = client.post(
        f"/api/investigations/incidents/{inc['id']}/start",
        json={"use_hindsight_memory": True},
    )
    assert resp.status_code == 201
    wf = resp.json()
    assert wf["used_historical_memory"] is False
    assert wf["memory_status"] == "unavailable"
    assert wf["memory_warning"] is not None
    assert wf["historical_matches"] == []
    assert wf["historical_memories_retrieved"] == 0


def test_llm_missing_key_error_and_openai_provider_support(client: TestClient) -> None:
    bad_settings = Settings(llm_provider="gemini", llm_api_key="", gemini_api_key="")
    app.dependency_overrides[get_llm_client] = lambda: ConfigurableLLMClient(bad_settings)

    inc = client.post(
        "/api/incidents",
        json={
            "title": "Missing LLM Key Test",
            "description": "Should return 503 configuration error without fabricating output.",
            "severity": "low",
            "status": "open",
            "source": "EDR",
        },
    ).json()

    err_resp = client.post(f"/api/investigations/incidents/{inc['id']}/start", json={})
    assert err_resp.status_code == 503

    # Verify OpenAI provider works with configurable provider/model
    oa_settings = _settings(hindsight_enabled=False, provider="openai")
    app.dependency_overrides[get_llm_client] = lambda: ConfigurableLLMClient(
        oa_settings, transport=_mock_openai_transport()
    )
    ok_resp = client.post(
        f"/api/investigations/incidents/{inc['id']}/start",
        json={"use_hindsight_memory": False},
    )
    assert ok_resp.status_code == 201
    assert ok_resp.json()["llm_provider"] == "openai"
    assert ok_resp.json()["llm_model"] == "gpt-4o-mini"


def test_scenario_e_baseline_vs_memory_evaluation_and_metrics(client: TestClient) -> None:
    fake_hs = StatefulFakeHindsightClient(available=True)
    # Pre-seed validated historical memory in cyberrecall-soc
    fake_hs.documents[("cyberrecall-soc", "incident-seed-1")] = {
        "id": "mem-seed-1",
        "document_id": "incident-seed-1",
        "content": "Validated SSH brute force remediation: block IP and enforce SSH keys.",
        "context": "ssh_brute_force",
        "metadata": {"remediation_outcome": "successful", "analyst_validated": "true"},
        "tags": ["validated"],
    }
    settings = _settings(hindsight_enabled=True)
    mem_svc = HindsightMemoryService(settings, client_factory=lambda _s: fake_hs)
    llm_client = ConfigurableLLMClient(settings, transport=_mock_gemini_transport())

    app.dependency_overrides[get_memory_service] = lambda: mem_svc
    app.dependency_overrides[get_llm_client] = lambda: llm_client

    eval_resp = client.post("/api/metrics/evaluations/run")
    assert eval_resp.status_code == 200
    data = eval_resp.json()
    assert data["cases_per_mode"] == 3
    assert len(data["cases"]) == 6
    assert data["baseline_avg_steps_reused"] == 0.0
    assert data["memory_assisted_avg_steps_reused"] > 0.0
    assert data["memory_assisted_avg_memories_retrieved"] >= 1.0
    assert len(data["limitations"]) >= 2

    metrics_resp = client.get("/api/metrics/investigations")
    assert metrics_resp.status_code == 200
    assert "total_investigations" in metrics_resp.json()
