"""Demo lifecycle: one-click load, repeat, reset, reload."""

from threatgraph.db import GraphStore
from threatgraph.demo import graph_status, load_demo, reset_demo


def test_load_repeat_reset_reload(tmp_path):
    store = GraphStore(tmp_path / "graph_db")
    sample = tmp_path / "sample_logs"
    try:
        first = load_demo(store, sample)
        assert first.detections.ok and len(first.detections.detections) == 6
        status = graph_status(store)
        assert status["detections"] == 6 and status["events"] == first.manifest["valid_events"]
        assert status["last_run"]["detection_count"] == 6

        again = load_demo(store, sample)            # judge clicks the button twice
        assert [d.id for d in again.detections.detections] == [d.id for d in first.detections.detections]
        s2 = graph_status(store)
        assert (s2["nodes"], s2["relationships"]) == (status["nodes"], status["relationships"])

        (sample / "notes.txt").write_text("not ours")  # reset must not touch unrelated files
        out = reset_demo(store, sample)
        assert out["nodes"] == status["nodes"] and out["files_removed"] == 6
        empty = graph_status(store)
        assert (empty["nodes"], empty["relationships"], empty["last_run"]) == (0, 0, None)
        assert (sample / "notes.txt").exists()
        assert not (sample / "auth.jsonl").exists()

        reloaded = load_demo(store, sample)
        assert len(reloaded.detections.detections) == 6
        assert graph_status(store)["nodes"] == status["nodes"]
    finally:
        store.close()
