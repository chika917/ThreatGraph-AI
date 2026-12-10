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
