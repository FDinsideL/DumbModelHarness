"""Adapter protocol tests. Stubbed loopback service, no weights or external requests."""
import json
import time
import unittest
from unittest.mock import MagicMock, patch
from harness.model import (LocalAdapter, ModelError, ModelActionError, ScriptedAdapter, compose_frame,
                           normalize_usage, parse_action)


def read_id(name="s1"):
    return json.dumps({"action":"read","span":name})


def endpoint_reply(text=None, finish="stop", usage=None):
    return {"model":"test-model","choices":[{"finish_reason":finish,
             "message":{"role":"assistant", "content":read_id() if text is None else text}}],
            "usage":usage or {"prompt_tokens":19,"completion_tokens":12}}


class Protocol(unittest.TestCase):
    def test_shapes(self):
        self.assertEqual(parse_action(read_id())["span"],"s1")
        self.assertEqual(parse_action('{"action":"propose","edits":[{"span":"x","replacement":""}]}')["edits"][0]["replacement"],"")
        self.assertEqual(parse_action('{"action":"decline","reason":"모호함"}')["reason"],"모호함")

    def test_fails_closed(self):
        for text in [
            '[]', '{}', '42', 'null', chr(96)*3+read_id()+chr(96)*3,
            read_id()+read_id(), read_id()[:-2],
            '{"action":"read","span":"old","span":"new"}',
            '{"action":"propose","edits":[{"span":"s","replacement":"1"},{"span":"s","replacement":"2"}]}',
            '{"action":"propose","edits":[]}', '{"action":"read","span":42}',
            '{"action":"read","span":"s","extra":"ignored?"}',
            '{"action":"run","command":"echo"}', '{"action":"decline","reason":NaN}',
            '{"action":"decline","reason":" "}', read_id('x'*257),
            '{"action":"decline","reason":"\\ud800"}', ' '*300000, '['*2100,
        ]:
            with self.subTest(text=text[:90]), self.assertRaises(ModelError):
                parse_action(text)

    def test_frame(self):
        owner = '순서를 "b,a"로.\n  공백   그대로'
        cases = [{"kind":"delta","argv":["--columns","b,a"]}]
        src = {"s1":"def f():\n    return 1\n"}
        f1 = compose_frame(owner,cases,src,{"got":1})
        src["s1"] = "return 2"
        f2 = compose_frame(owner,cases,src,{"got":2})
        c1,w1 = f1.messages()[1]["content"].split("\n")
        c2,w2 = f2.messages()[1]["content"].split("\n")
        self.assertEqual(c1,c2)
        self.assertEqual(json.loads(c1)["intent"],owner)
        self.assertEqual(json.loads(w1)["witness"],{"got":1})
        self.assertEqual(json.loads(w2)["spans"],src)
        f2.messages()[0]["content"] = "mutated"
        self.assertNotEqual(f2.messages()[0]["content"],"mutated")
        with self.assertRaises(ModelError):
            compose_frame(owner,cases,src,input_byte_limit=5)

    def test_fixture_label_and_empty_no_fallback(self):
        f = compose_frame("change",[],{})
        m = ScriptedAdapter([read_id()])
        g = m.generate(f,20,time.monotonic()+1,"r")
        self.assertEqual(g.usage.source,"scripted")
        self.assertIsNone(g.usage.input_tokens)
        with self.assertRaises(ModelError):
            m.generate(f,20,time.monotonic()+1,"r")


class Meter(unittest.TestCase):
    def test_separate_fields(self):
        u = normalize_usage({"prompt_tokens":100,"completion_tokens":13,
                             "prompt_tokens_details":{"cached_tokens":17,"cache_write_tokens":9},
                             "completion_tokens_details":{"reasoning_tokens":4}})
        self.assertEqual((u.uncached_tokens,u.output_tokens), (74,13))
        self.assertEqual(u.reasoning_tokens,4)
        self.assertEqual(normalize_usage(None).source,"unknown")

    def test_unknown_not_zero(self):
        u = normalize_usage({"prompt_tokens":100,"completion_tokens":15,
                             "prompt_tokens_details":{"cached_tokens":0}})
        self.assertEqual(u.cache_read_tokens,0)
        self.assertIsNone(u.uncached_tokens)
        self.assertIsNone(u.reasoning_tokens)
        self.assertIsNone(u.cache_write_tokens)

    def test_bad_meters(self):
        for usage in [{"prompt_tokens":True},{"completion_tokens":-1},
                      {"prompt_tokens":1,"prompt_tokens_details":{"cached_tokens":3}},
                      {"completion_tokens":1,"completion_tokens_details":{"reasoning_tokens":2}}]:
            with self.assertRaises(ModelError):
                normalize_usage(usage)


class Adapter(unittest.TestCase):
    def setUp(self):
        self.m = LocalAdapter("http://127.0.0.1:8090/v1", "test-model")
        self.f = compose_frame("change",[],{"1":"source"})
        self.t = time.monotonic()+4
        self.models = {"data":[{"id":"test-model"}]}
        self.count = {"object":"response.input_tokens","input_tokens":19}

    def test_endpoint_scope(self):
        for ep in ["https://example.test/v1","http://user:pw@localhost:80/v1",
                   "http://192.0.2.1/v1","http://127.0.0.1:0/v1","http://127.0.0.1/foo",
                   "http://127.0.0.1/v1?target=remote","http://127.0.0.1/v1#x",
                   "file:///v1","http://[::1%25eth0]/v1"]:
            with self.subTest(ep=ep),self.assertRaises(ModelError):
                LocalAdapter(ep,"model")
        self.assertEqual(LocalAdapter("http://localhost:8000/v1","x")._host,"127.0.0.1")
        self.assertEqual(LocalAdapter("http://[::1]:8000/v1","x")._host,"::1")

    def test_exact_native_count_same_generation_payload(self):
        with patch.object(self.m,"_request",side_effect=[self.models,self.count,endpoint_reply()]) as req:
            got = self.m.generate(self.f,16,self.t,"r-1",max_input=19)
        self.assertEqual(got.action["span"],"s1")
        calls=[c.args for c in req.call_args_list]
        self.assertEqual([c[1] for c in calls],
                         ["/v1/models","/v1/chat/completions/input_tokens","/v1/chat/completions"])
        self.assertEqual(calls[1][2],calls[2][2])
        self.assertEqual(calls[2][-1],"r-1")

    def test_fails_before_generation(self):
        for responses in [[{"data":[{"id":"wrong"}]}], [self.models,{}],
                          [self.models,{"object":"response.input_tokens","input_tokens":45}]]:
            with patch.object(self.m,"_request",side_effect=responses) as req, self.assertRaises(ModelError):
                self.m.generate(self.f,16,self.t,"r-1",max_input=20)
            self.assertFalse(any(c.args[1] == "/v1/chat/completions" for c in req.call_args_list))

    def test_charge_after_bad_reply(self):
        for resp in [endpoint_reply(finish="length"),endpoint_reply(text="bad"),
                     endpoint_reply(usage={"prompt_tokens":11,"completion_tokens":12}),
                     endpoint_reply(usage={"prompt_tokens":19,"completion_tokens":17}),
                     dict(endpoint_reply(),model="wrong")]:
            with patch.object(self.m,"_request",side_effect=[self.models,self.count,resp]) as req, self.assertRaises(ModelError) as caught:
                self.m.generate(self.f,16,self.t,"r",max_input=20)
            self.assertIsNotNone(caught.exception.usage.output_tokens)
            self.assertEqual(req.call_count,3)

    def test_only_complete_invalid_action_is_repairable(self):
        with patch.object(self.m,"_request",side_effect=[self.models,self.count,endpoint_reply(text="not an action")]):
            with self.assertRaises(ModelActionError) as wrong:
                self.m.generate(self.f,16,self.t,"r",max_input=20)
            self.assertEqual(wrong.exception.usage.input_tokens,19)
        for obj in [endpoint_reply(text="not JSON",finish="length"),
                    endpoint_reply(text="bad",usage={"prompt_tokens":21,"completion_tokens":10}),
                    endpoint_reply(text="bad",usage={"prompt_tokens":19,"completion_tokens":200}),
                    endpoint_reply(text=42),endpoint_reply(text="x"*262145),
                    dict(endpoint_reply(text="bad"),model="unexpected")]:
            with patch.object(self.m,"_request",side_effect=[self.models,self.count,obj]), self.assertRaises(ModelError) as fail:
                self.m.generate(self.f,16,self.t,"r",max_input=20)
            self.assertNotIsInstance(fail.exception,ModelActionError)

    def test_script_simulates_only_completed_text(self):
        adapter=ScriptedAdapter(["bad",17])
        with self.assertRaises(ModelActionError) as fail:
            adapter.generate(self.f,16,self.t,"r")
        self.assertEqual(fail.exception.usage.source,"scripted")
        with self.assertRaises(ModelError) as malformed:
            adapter.generate(self.f,16,self.t,"r2")
        self.assertNotIsInstance(malformed.exception,ModelActionError)

    def test_transport_errors_are_distinct_sanitized_and_not_retried(self):
        from http.client import BadStatusLine
        private = "SENSITIVE-DO-NOT-LOG"
        samples = [
            ("connect", ConnectionRefusedError(private), "local model connection refused"),
            ("connect", PermissionError(private), "local model connection denied"),
            ("headers", TimeoutError(private), "local model transport timed out"),
            ("headers", BadStatusLine(private), "invalid local model HTTP response"),
            ("body", ConnectionResetError(private), "local model connection interrupted"),
            ("body", BrokenPipeError(private), "local model connection interrupted"),
            ("connect", OSError(private), "local model transport or encoding error"),
            ("utf8", None, "local model response is not UTF-8"),
        ]
        for stage, failure, expected in samples:
            with self.subTest(stage=stage, expected=expected):
                conn = MagicMock()
                response = conn.getresponse.return_value
                response.status, response.chunked = 200, False
                response.getheader.return_value = None
                if stage == "utf8":
                    response.read.return_value = b"\xff" + private.encode()
                else:
                    {"connect":conn.connect, "headers":conn.getresponse,
                     "body":response.read}[stage].side_effect = failure
                with patch("harness.model.http.client.HTTPConnection",return_value=conn) as factory:
                    with self.assertRaises(ModelError) as failure_info:
                        self.m.generate(self.f, 16, self.t, "sample")
                self.assertEqual(str(failure_info.exception), expected)
                self.assertNotIsInstance(failure_info.exception, ModelActionError)
                self.assertIsNone(failure_info.exception.usage)
                factory.assert_called_once()
                conn.close.assert_called_once()

    def test_no_redirect_or_proxy(self):
        conn = MagicMock()
        conn.getresponse.return_value.status=302
        with patch("harness.model.http.client.HTTPConnection", return_value=conn) as constructor:
            with self.assertRaisesRegex(ModelError,"HTTP 302"):
                self.m.generate(self.f,15,self.t,"r")
        self.assertEqual(constructor.call_count,1)
        self.assertEqual(constructor.call_args.args,("127.0.0.1",8090))
        conn.request.assert_called_once()
        method,path=conn.request.call_args.args
        self.assertEqual((method,path),("GET","/v1/models"))
        self.assertNotIn("Authorization",conn.request.call_args.kwargs["headers"])
        conn.close.assert_called_once()

    def test_truncated_body_is_transport_error_even_when_json_looks_complete(self):
        conn = MagicMock()
        res = conn.getresponse.return_value
        res.status, res.chunked = 200, False
        wire = json.dumps(endpoint_reply()).encode()
        res.getheader.return_value = str(len(wire)+5)
        res.read.return_value = wire
        with patch("harness.model.http.client.HTTPConnection",return_value=conn):
            with self.assertRaisesRegex(ModelError,"incomplete HTTP response") as fail:
                self.m._request("POST","/v1/chat/completions",{},self.t,"safe-id")
        self.assertNotIsInstance(fail.exception,ModelActionError)
        conn.request.assert_called_once()

    def test_preflight_cannot_send_source_to_model_chooser(self):
        # Presence somewhere in a list is not a pinned single model server.
        with patch.object(self.m, "_request",return_value={"data":[{"id":"other"},{"id":"test-model"}]}) as wire:
            with self.assertRaisesRegex(ModelError, "single model"):
                self.m.generate(self.f,16,self.t,"r",max_input=20)
        self.assertEqual(wire.call_args.args[:3],("GET","/v1/models",None))
        wire.assert_called_once()

    def test_deadline_and_identity(self):
        with patch("harness.model.http.client.HTTPConnection") as http:
            with self.assertRaises(ModelError):
                self.m.generate(self.f,12,time.monotonic()-1,"r")
            with self.assertRaises(ModelError):
                self.m.generate(self.f,12,self.t,"not a header\n")
            http.assert_not_called()


if __name__ == "__main__":
    unittest.main()
