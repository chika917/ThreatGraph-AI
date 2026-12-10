"""UI smoke tests: run the real Streamlit app headlessly against a temporary database."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATGRAPH_DB_PATH", str(tmp_path / "graph_db"))
    monkeypatch.setenv("THREATGRAPH_SAMPLE_DIR", str(tmp_path / "sample_logs"))
    return tmp_path


def _text(at: AppTest) -> str:
    return "\n".join(m.value for m in at.markdown) + "\n".join(m.value for m in at.sidebar.markdown)


def _loaded_app() -> AppTest:
    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    at.button(key="hero_load_demo").click().run()
    assert not at.exception, at.exception
    return at


def test_empty_state_offers_demo(app_env):
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    assert "No telemetry loaded yet" in _text(at)
    assert at.button(key="hero_load_demo").label == "Load Demo Scenario"
    assert at.sidebar.button(key="sidebar_load_demo").label == "Load Demo Scenario"
    assert at.sidebar.button(key="sidebar_reset").disabled


def test_one_click_demo_populates_dashboard(app_env):
    at = _loaded_app()
    text = _text(at)
    assert any("6 confirmed findings" in s.value for s in at.success), [s.value for s in at.success]
    for title in ("Password spray from 10.10.1.114", "adm-jchen moved laterally", "winword.exe spawned powershell.exe",
                  "WS-014 beaconing to 203.0.113.66", "uploaded from FS-01", "Blast radius"):
        assert title in text, title
    assert "Control checks" in text and "NOT FLAGGED" in text
    assert "Confirmed findings" in text
    assert not at.sidebar.button(key="sidebar_reset").disabled


def test_detections_page_shows_full_evidence(app_env):
    at = _loaded_app()
    at.switch_page("views/detections.py").run()
    assert not at.exception, at.exception
    text = _text(at)
    assert "Why it triggered." in text
    assert len(at.tabs) == 4
    assert any("MATCH" in c.value for c in at.code)        # exact Cypher shown
    assert at.dataframe                                     # findings table + supporting events table


def test_rerun_query_button_reproduces_finding(app_env):
    at = _loaded_app()
    at.switch_page("views/detections.py").run()
    btn = next(b for b in at.button if b.key and b.key.startswith("rerun_"))
    btn.click().run()
    assert not at.exception, at.exception
    assert any("row(s)" in s.value for s in at.success)


def test_open_evidence_navigates_to_selected_finding(app_env):
    at = _loaded_app()
    open_btn = next(b for b in at.button if b.key and b.key.startswith("open_EXFIL"))
    open_btn.click().run()
    assert not at.exception, at.exception
    assert at.session_state["selected_detection"].startswith("EXFIL")


def test_investigation_pages_handle_an_empty_database(app_env):
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    for page in ("views/graph.py", "views/timeline.py"):
        at.switch_page(page).run()
        assert not at.exception, (page, at.exception)
        assert any("Load Demo Scenario" in i.value for i in at.info), page


def test_attack_graph_page_inspect_and_expand(app_env):
    at = _loaded_app()
    assert "Attack chain" in _text(at)                          # dashboard strip
    at.button(key="dash_graph").click().run()
    assert not at.exception, at.exception
    assert "nodes" in _text(at) and "Cypher queries" in _text(at)
    inspect = at.selectbox(key="graph_inspect")
    assert len(inspect.options) >= 20
    # Select the C2 IP (as a click would) and check the inspector shows the inferred link, labelled.
    assert any("203.0.113.66" in o for o in inspect.options)
    at.session_state["graph_inspect"] = "IP:203.0.113.66"
    at.run()
    assert not at.exception, at.exception
    text = _text(at)
    assert "INFERRED - NOT DIRECTLY OBSERVED" in text and "LIKELY_INITIATED" in text
    at.button(key="graph_expand_btn").click().run()
    assert not at.exception, at.exception
    assert at.session_state["graph_expanded"] == ["IP:203.0.113.66"]
    # Other views build without errors.
    for mode in ("detection", "entity"):
        at.session_state["graph_mode"] = mode
        at.run()
        assert not at.exception, (mode, at.exception)


def test_detection_opens_in_graph_and_timeline(app_env):
    at = _loaded_app()
    at.switch_page("views/detections.py").run()
    det = at.session_state["selected_detection"]
    at.button(key=f"det_graph_{det}").click().run()
    assert not at.exception, at.exception
    assert at.session_state["graph_mode"] == "detection" and at.session_state["graph_detection"] == det
    at.switch_page("views/detections.py").run()
    at.button(key=f"det_tl_{det}").click().run()
    assert not at.exception, at.exception
    assert at.session_state["tl_det"] == det
    assert at.dataframe                                        # filtered timeline table


def test_timeline_event_navigates_to_detection_and_graph(app_env):
    at = _loaded_app()
    at.switch_page("views/timeline.py").run()
    assert not at.exception, at.exception
    assert "Initial access" in _text(at) and "Exfiltration" in _text(at)
    open_btn = next(b for b in at.button if b.key and b.key.startswith("tl_open_"))
    target = open_btn.key.removeprefix("tl_open_")
    open_btn.click().run()
    assert not at.exception, at.exception
    assert at.session_state["selected_detection"] == target
    at.switch_page("views/timeline.py").run()
    ent = next(b for b in at.button if b.key and b.key.startswith("tl_ent_"))
    ent.click().run()
    assert not at.exception, at.exception
    assert at.session_state["graph_inspect"]


def _ai_page(at: AppTest) -> AppTest:
    at.switch_page("views/assistant.py").run()
    assert not at.exception, at.exception
    return at


def _dets():
    from threatgraph.detection.engine import load_detections
    from threatgraph.ui import state
    return load_detections(state.store())


def test_assistant_without_api_key(app_env, monkeypatch):
    from tests import fake_ai
    fake = fake_ai.install(monkeypatch, lambda kw: {}, api_key=None)
    at = _ai_page(_loaded_app())
    text = _text(at)
    assert "The AI assistant is not configured" in text and "ANTHROPIC_API_KEY" in text
    assert "Claude Pro/Max subscription does not provide API access" in text
    assert at.button(key="ai_sq_0").disabled and at.button(key="ai_gen_report").disabled
    assert any("CONFIRMED FINDINGS" in c.value for c in at.code)       # evidence still inspectable
    assert "not configured" in _text(at)                                # sidebar status
    for page in ("views/dashboard.py", "views/graph.py", "views/timeline.py"):   # rest of the app unaffected
        at.switch_page(page).run()
        assert not at.exception, (page, at.exception)
    assert fake.calls == []


def test_assistant_answers_with_validated_evidence(app_env, monkeypatch):
    from tests import fake_ai
    at = _loaded_app()
    fake_ai.install(monkeypatch, lambda kw: fake_ai.grounded_answer(_dets()))
    at = _ai_page(at)
    at.button(key="ai_sq_0").click().run()
    assert not at.exception, at.exception
    text = _text(at)
    assert "What happened in this attack?" in text
    for label in ("CONFIRMED", "INFERRED", "HYPOTHESIS", "RECOMMENDATION · IMMEDIATE", "Before acting"):
        assert label in text, label
    assert "✓ PROCCHAIN-" in text
    # A reference opens the corresponding finding.
    ref = next(b for b in at.button if b.key and b.key.startswith("ai_ref_0_f_"))
    ref.click().run()
    assert not at.exception, at.exception
    assert at.session_state["selected_detection"] == ref.key.removeprefix("ai_ref_0_f_")


def test_assistant_flags_fabricated_evidence(app_env, monkeypatch):
    from tests import fake_ai
    at = _loaded_app()
    fake_ai.install(monkeypatch, lambda kw: fake_ai.fabricated_answer(_dets()))
    at = _ai_page(at)
    at.button(key="ai_sq_1").click().run()
    assert not at.exception, at.exception
    text = _text(at)
    assert "UNSUPPORTED" in text and 'class="tg-ref bad"' in text and "AUTH-999999" in text
    assert "Validation" in text and "6.6.6.6" in text
    assert not any(b.key and "AUTH-999999" in b.key for b in at.button)   # fake IDs never become links


def test_assistant_rate_limit_is_reported_and_app_keeps_working(app_env, monkeypatch):
    import anthropic
    from tests import fake_ai
    at = _loaded_app()
    fake_ai.install(monkeypatch, fake_ai.raising(fake_ai.api_error(anthropic.RateLimitError, 429)))
    at = _ai_page(at)
    at.button(key="ai_sq_2").click().run()
    assert not at.exception, at.exception
    assert any("rate limit" in e.value for e in at.error)
    at.switch_page("views/detections.py").run()
    assert not at.exception, at.exception


def test_incident_report_and_exports(app_env, monkeypatch):
    from tests import fake_ai
    at = _loaded_app()
    fake = fake_ai.install(monkeypatch, lambda kw: fake_ai.report_data(_dets()))
    at = _ai_page(at)
    at.button(key="ai_gen_report").click().run()
    assert not at.exception, at.exception
    text = _text(at)
    for heading in ("Executive summary", "Incident timeline", "Credential compromise", "Lateral movement",
                    "Recommended containment actions", "Recommended follow-up investigations"):
        assert heading in text, heading
    assert "ghost-user" in text                                          # flagged in validation notes only
    assert fake.calls and fake.calls[0]["output_config"]["effort"] == "high"
    keys = {b.key for b in at.get("download_button")}
    assert {"ai_dl_md", "ai_dl_pdf"} <= keys


def test_ask_assistant_from_a_finding(app_env, monkeypatch):
    from tests import fake_ai
    at = _loaded_app()
    fake = fake_ai.install(monkeypatch, lambda kw: fake_ai.grounded_answer(_dets()))
    at.switch_page("views/detections.py").run()
    det = at.session_state["selected_detection"]
    at.button(key=f"det_ai_{det}").click().run()
    assert not at.exception, at.exception
    assert at.session_state["ai_focus"] == det
    assert fake.calls and det in fake.calls[0]["messages"][0]["content"]


ALL_PAGES = ("views/dashboard.py", "views/detections.py", "views/graph.py", "views/timeline.py",
             "views/assistant.py")


def _visit_all(at: AppTest) -> dict[str, str]:
    seen = {}
    for page in ALL_PAGES:
        at.switch_page(page).run()
        assert not at.exception, (page, at.exception)
        seen[page] = _text(at) + "\n".join(x.value for x in list(at.info) + list(at.success) + list(at.warning))
    return seen


def test_every_page_renders_on_empty_loaded_and_benign_data(app_env, monkeypatch, tmp_path):
    from tests import fake_ai
    fake_ai.install(monkeypatch, lambda kw: {}, api_key=None)
    # empty
    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    empty = _visit_all(at)
    for page in ALL_PAGES[1:]:
        assert "Load Demo Scenario" in empty[page] or "No findings yet" in empty[page], page
    # demo data
    loaded = _visit_all(_loaded_app())
    assert "Investigation overview" in loaded["views/dashboard.py"]
    # benign-only data: rules find nothing; every page says so instead of failing
    from threatgraph.data.generator import generate
    from threatgraph.db import get_store
    from threatgraph.detection.engine import run_detections
    from threatgraph.ingest.loader import ingest_directory
    from threatgraph.config import load_settings
    from threatgraph.demo import reset_demo
    from threatgraph.ui import state
    store = state.store()
    reset_demo(store, load_settings().sample_logs_dir)
    generate(tmp_path / "benign", include_attack=False)
    ingest_directory(store, tmp_path / "benign")
    run_detections(store)
    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    benign = _visit_all(at)
    assert "found nothing" in benign["views/dashboard.py"]
    assert "no attack timeline" in benign["views/timeline.py"]
    assert "no incident to investigate" in benign["views/assistant.py"]
    at.switch_page("views/graph.py").run()
    assert not at.exception, at.exception
    assert at.session_state["graph_mode"] == "entity"            # no attack path -> entity exploration
    assert at.selectbox(key="graph_entity").value.startswith("Host:")


def test_reset_requires_confirmation_and_empties_graph(app_env):
    at = _loaded_app()
    at.sidebar.button(key="sidebar_reset").click().run()
    assert not at.exception, at.exception
    confirm = at.button(key="reset_confirm")
    assert confirm.disabled                                  # blocked until acknowledged
    at.checkbox(key="reset_ack").check().run()
    at.button(key="reset_confirm").click().run()
    assert not at.exception, at.exception
    assert "No telemetry loaded yet" in _text(at)
    assert any("Reset complete" in i.value for i in at.info)
