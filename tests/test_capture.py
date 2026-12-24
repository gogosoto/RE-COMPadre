"""Traffic captures made by other tools (HAR). The capture is built here, so every expected answer is known."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from recompadre import cli  # noqa: E402

SRC = "function setup() {\n  return 1;\n}\nfunction sendOrder(cart) {\n  return fetch('/api/order', {method: 'POST', body: JSON.stringify(cart)});\n}\nfunction pay() { return sendOrder({}); }\n"
SECRETS = ["hunter2", "planted-value-" + "x" * 60, "sessionid-9f8e7d", "4111111111111111", "Bearer abc.def.ghi", "reply-secret-77"]


def har(tmp_path, entries=None, **log):
    line = SRC.split("\n")
    at = lambda name: {"functionName": "q", "url": "https://shop.example/app.js?v=3", "lineNumber": next(i for i, x in enumerate(line) if x.startswith("function " + name)) + (1 if name == "sendOrder" else 0),   # noqa: E731
                       "columnNumber": 9 if name == "sendOrder" else 16}
    e = entries if entries is not None else [
        {"request": {"method": "GET", "url": "https://shop.example/app.js?v=3", "headers": [{"name": "Cookie", "value": "sid=" + SECRETS[2]}]}, "_resourceType": "script",
         "response": {"status": 200, "content": {"mimeType": "application/javascript", "text": SRC}}},
        {"request": {"method": "POST", "url": f"https://user:{SECRETS[0]}@shop.example/api/order?token={SECRETS[1]}&page=2",
                     "headers": [{"name": "Authorization", "value": SECRETS[4]}], "cookies": [{"name": "sid", "value": SECRETS[2]}],
                     "postData": {"mimeType": "application/json", "text": json.dumps({"card": SECRETS[3], "amount": 5})}},
         "response": {"status": 201, "content": {"mimeType": "application/json", "text": json.dumps({"receipt": SECRETS[5]})}},
         "_resourceType": "fetch", "_initiator": {"type": "script", "stack": {"callFrames": [at("sendOrder")], "parent": {"callFrames": [at("pay")]}}}},
        {"request": {"method": "GET", "url": "https://shop.example/logo.png"}, "response": {"status": 200, "content": {"mimeType": "image/png"}}, "_resourceType": "image"},
        {"request": {"method": "GET", "url": "wss://shop.example/live"}, "response": {"status": 101}, "_resourceType": "websocket",
         "_webSocketMessages": [{"type": "send", "data": SECRETS[5]}, {"type": "receive", "data": "x"}, {"type": "receive", "data": "y"}]},
        {"request": {"method": "GET"}}, "junk", None]
    p = tmp_path / "shop.har"
    p.write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "TestBrowser", "version": "9"}, "entries": e, **log}}))
    return str(p)


def test_a_capture_lists_requests_and_who_sent_them(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                                                   # no project here: names come from the script inside the capture
    code, t = cli.execute(["watch", "--capture", har(tmp_path)])
    assert code == 0, t
    assert "made by TestBrowser 9" in t and "nothing was opened or run" in t
    assert "POST https://shop.example/api/order?token=***&page=2  201  fetch  sends {card, amount}" in t
    assert "sent by app.js::sendOrder at app.js:5:10" in t and "called from app.js::pay at app.js:7:17" in t
    assert "live connection wss://shop.example/live: 1 message(s) sent, 2 received" in t
    assert "1 of them are images, fonts and styles" in t and "logo.png" not in t


def test_no_secret_from_a_capture_is_printed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    t = cli.execute(["watch", "--capture", har(tmp_path)])[1]
    for s in SECRETS:
        assert s not in t, s
    assert "user:" not in t


def test_a_capture_without_call_stacks_says_so(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    t = cli.execute(["watch", "--capture", har(tmp_path, [{"request": {"method": "GET", "url": "https://a.example/x\x1b[31m"}, "response": {"status": 200}}])])[1]
    assert "kept no call stacks" in t and "\x1b" not in t


def test_bad_captures_are_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cases = {"empty.har": b"", "text.har": b"hello", "list.har": b"[1, 2]", "nolog.har": b'{"log": {"entries": 5}}', "deep.har": b"[" * 100000,
             "wire.pcap": b"\xd4\xc3\xb2\xa1" + bytes(40), "wire.pcapng": b"\x0a\x0d\x0d\x0a" + bytes(40)}
    for name, data in cases.items():
        (tmp_path / name).write_bytes(data)
        code, t = cli.execute(["watch", "--capture", str(tmp_path / name)])
        assert code != 0 and ("not a HAR capture" in t or "Wireshark" in t), (name, t)
    assert "Wireshark capture" in cli.execute(["watch", "--capture", str(tmp_path / "wire.pcap")])[1]
    assert cli.execute(["watch", "--capture", str(tmp_path / "missing.har")])[0] != 0
