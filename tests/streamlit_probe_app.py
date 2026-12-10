"""Minimal Streamlit script used by test_store.py to exercise GraphStore under Streamlit."""

import streamlit as st

from threatgraph.db import get_store


@st.cache_resource
def _store(path: str):
    return get_store(path)


store = _store(st.query_params["db"])
store.query("CREATE (:Run)")
st.markdown(f"count={store.query('MATCH (r:Run) RETURN count(r) AS n').scalar()}")
