"""Tests del adaptador de OpenSearch (httpx mockeado, sin servidor real)."""

import base64
from unittest.mock import MagicMock, patch

import pytest

from mamori.adapters.opensearch import OpenSearchAdapter


def test_search_posts_query_dsl():
    adapter = OpenSearchAdapter("https://search.example:9200", api_key="abc123")
    with patch("httpx.post") as mock_post:
        resp = MagicMock()
        resp.json.return_value = {"hits": {"total": {"value": 3}}}
        mock_post.return_value = resp

        out = adapter.search("logs-*", {"query": {"match_all": {}}})

    assert out == {"hits": {"total": {"value": 3}}}
    args, kwargs = mock_post.call_args
    assert args[0] == "https://search.example:9200/logs-*/_search"
    assert kwargs["json"] == {"query": {"match_all": {}}}
    assert kwargs["headers"]["Authorization"] == "ApiKey abc123"
    assert kwargs["verify"] is True


def test_read_get_with_params():
    adapter = OpenSearchAdapter("http://localhost:9200")
    with patch("httpx.get") as mock_get:
        resp = MagicMock()
        resp.json.return_value = {"count": 1}
        mock_get.return_value = resp

        out = adapter.read("_cluster/health", params={"timeout": "5s"})

    assert out == {"count": 1}
    args, kwargs = mock_get.call_args
    assert args[0] == "http://localhost:9200/_cluster/health"
    assert kwargs["params"] == {"timeout": "5s"}


def test_basic_auth_header():
    adapter = OpenSearchAdapter("http://localhost:9200", username="analyst", password="s3cret")
    header = adapter._headers["Authorization"]
    assert header.startswith("Basic ")
    decoded = base64.b64decode(header.split(" ", 1)[1]).decode()
    assert decoded == "analyst:s3cret"


def test_trailing_slash_normalized():
    adapter = OpenSearchAdapter("http://localhost:9200/")
    assert adapter.base == "http://localhost:9200"


def test_write_denied():
    adapter = OpenSearchAdapter("http://localhost:9200")
    with pytest.raises(PermissionError, match="escritura"):
        adapter.write(index="logs-*", action="delete")
