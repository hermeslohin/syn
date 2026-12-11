import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402
"""✨ Draft with the event reviewer: the 📝 artifact popover asks the event reviewer model for a benign / expected /
suspicious note grounded in Syn's notes, events and threat intel; nothing is saved until the person submits it."""
import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402
import kb  # noqa: E402
import notesuggest  # noqa: E402


class NoteSuggestTest(unittest.TestCase):

    def setUp(self):
        with kb._db() as c:
            c.execute("DELETE FROM host_notes")
            c.execute("DELETE FROM note_artifacts")

    def _run(self, verdict, answer):
        seen = {}

        def fake(target, system, user, max_tokens, purpose, actor, **kw):
            seen.update(system=system, user=user, purpose=purpose, schemas=kw.get("schemas"))
            return json.dumps(answer), {"prompt": 10, "completion": 5}, 0.1
        with mock.patch.object(corr_llm, "_target", return_value={"provider": "lmstudio", "model": "test-reviewer"}), \
                mock.patch.object(corr_llm, "_complete", side_effect=fake), \
                mock.patch.object(notesuggest, "_events", return_value=[{"event": "IDS: ET INFO lookup of cdn.example", "reviewer": "benign (0.9): CDN"}]), \
                mock.patch.object(notesuggest, "_intel", return_value={"feeds": []}):
            before = len(kb.host_notes())
            r = notesuggest.suggest("dom:cdn.example", verdict, "alice")
            self.assertEqual(len(kb.host_notes()), before, "a draft is never saved")
        return r, seen

    def test_draft_uses_reviewer_and_context(self):
        """The draft comes from the event reviewer model (purpose note-suggest) with the chosen call, the artifact's notes
        and the events naming it; the text box gets the text, nothing is stored.
        REQ: STO-24"""
        kb.add_host_note({"dom": "cdn.example"}, "Vendor CDN for the TV apps", "role", author="user:alice")
        r, seen = self._run("expected", {"text": "Expected: vendor CDN used by the TV apps.", "fits": True, "caveat": ""})
        self.assertEqual(r["text"], "Expected: vendor CDN used by the TV apps.")
        self.assertTrue(r["fits"])
        self.assertEqual((r["events"], r["notes"], r["model"]), (1, 1, "test-reviewer"))
        self.assertEqual(seen["purpose"], "note-suggest")
        self.assertIn("EXPECTED", seen["user"])
        self.assertIn("Vendor CDN for the TV apps", seen["user"])
        self.assertIn("ET INFO lookup of cdn.example", seen["user"])
        self.assertIsNotNone(seen["schemas"])

    def test_call_not_supported_says_so(self):
        """When the evidence does not support the chosen call the draft carries fits=false and the reason.
        REQ: STO-24"""
        r, _ = self._run("benign", {"text": "Benign: ...", "fits": False, "caveat": "A threat-intel feed lists it."})
        self.assertFalse(r["fits"])
        self.assertEqual(r["caveat"], "A threat-intel feed lists it.")

    def test_bad_input_and_empty_answer(self):
        """Only benign / expected / suspicious; an empty model answer is an error, not an empty draft.
        REQ: STO-24"""
        with self.assertRaises(ValueError):
            notesuggest.suggest("dom:cdn.example", "malicious")
        with self.assertRaises(ValueError):
            notesuggest.suggest("nonsense", "benign")
        with self.assertRaises(RuntimeError):
            self._run("benign", {"text": "", "fits": True, "caveat": ""})

    def test_event_draft(self):
        """Open events 📝: a draft for one event comes from the event reviewer with the event, its reviewer label and its
        notes; an unknown event is refused; nothing is saved.
        REQ: STO-24"""
        ctx = {"event": {"label": "iot-new-domain: cam - contacted ntp.org"}, "reviewer": "benign (0.9): NTP",
               "notes_on_event": [], "notes_on_artifacts": [{"on": "dom:ntp.org", "by": "person", "text": "time sync"}]}
        seen = {}

        def fake(target, system, user, max_tokens, purpose, actor, **kw):
            seen.update(system=system, user=user)
            return json.dumps({"text": "Expected: camera syncing time with ntp.org.", "fits": True, "caveat": ""}), {}, 0.1
        with mock.patch.object(corr_llm, "_target", return_value={"provider": "lmstudio", "model": "m"}), \
                mock.patch.object(corr_llm, "_complete", side_effect=fake), mock.patch.object(notesuggest, "event_context", return_value=ctx):
            r = notesuggest.suggest_event("f|iot-new-domain|x", "expected", "alice")
        self.assertEqual(r["text"], "Expected: camera syncing time with ntp.org.")
        self.assertEqual(r["notes"], 1)
        self.assertIn("security EVENT", seen["system"])
        self.assertIn("contacted ntp.org", seen["user"])
        with self.assertRaises(ValueError):
            notesuggest.event_context("no-such-event|x")


if __name__ == "__main__":
    unittest.main()
