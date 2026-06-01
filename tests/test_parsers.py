"""Tests for the HAR and raw HTTP parsers."""

from __future__ import annotations

import json

import pytest

from websec_scanner.parsers import ParseError, parse_path
from websec_scanner.parsers.har import parse_har
from websec_scanner.parsers.raw import parse_raw_http

HAR = {
    "log": {
        "version": "1.2",
        "entries": [
            {
                "request": {
                    "method": "get",
                    "url": "https://a.test/",
                    "headers": [{"name": "Origin", "value": "https://b.test"}],
                },
                "response": {
                    "status": 200,
                    "headers": [
                        {"name": "Content-Type", "value": "text/html"},
                        {"name": "Set-Cookie", "value": "id=1"},
                    ],
                    "content": {"mimeType": "text/html", "text": "<html>"},
                },
            }
        ],
    }
}


def test_parse_har_basic():
    responses = parse_har(json.dumps(HAR))
    assert len(responses) == 1
    r = responses[0]
    assert r.url == "https://a.test/"
    assert r.method == "GET"
    assert r.status == 200
    assert r.response_headers.get("Content-Type") == "text/html"
    assert r.request_headers.get("Origin") == "https://b.test"
    assert r.set_cookies() == ["id=1"]


def test_parse_har_invalid_json():
    with pytest.raises(ValueError):
        parse_har("{not json")


def test_parse_har_missing_log():
    with pytest.raises(ValueError):
        parse_har('{"foo": 1}')


def test_parse_har_skips_non_dict_entry():
    data = {"log": {"entries": ["nope", HAR["log"]["entries"][0]]}}
    assert len(parse_har(json.dumps(data))) == 1


def test_parse_raw_basic():
    raw = "HTTP/2 200\nContent-Type: text/html\nServer: nginx\n\n<html>body</html>"
    responses = parse_raw_http(raw, default_url="https://x.test/")
    r = responses[0]
    assert r.status == 200
    assert r.url == "https://x.test/"
    assert r.response_headers.get("Server") == "nginx"
    assert "body" in r.body


def test_parse_raw_url_annotation():
    raw = "# @url: https://y.test/p\n# @method: POST\nHTTP/1.1 404 Not Found\n\nx"
    r = parse_raw_http(raw)[0]
    assert r.url == "https://y.test/p"
    assert r.method == "POST"
    assert r.status == 404


def test_parse_raw_no_status_line():
    with pytest.raises(ValueError):
        parse_raw_http("not an http response")


def test_parse_path_har(tmp_path):
    p = tmp_path / "c.har"
    p.write_text(json.dumps(HAR), encoding="utf-8")
    assert len(parse_path(p)) == 1


def test_parse_path_raw(tmp_path):
    p = tmp_path / "c.http"
    p.write_text("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html>", encoding="utf-8")
    assert parse_path(p)[0].status == 200


def test_parse_path_sniff_json(tmp_path):
    p = tmp_path / "capture.dat"
    p.write_text(json.dumps(HAR), encoding="utf-8")
    assert len(parse_path(p)) == 1


def test_parse_path_missing_file(tmp_path):
    with pytest.raises(ParseError):
        parse_path(tmp_path / "nope.har")
