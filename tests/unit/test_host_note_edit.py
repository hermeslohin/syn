import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402
"""People edit host / internet / artifact notes, the AI's included; an edited note is the person's and authoritative."""
import unittest  # noqa: E402

import kb  # noqa: E402


class PersonEditTest(unittest.TestCase):
    """A person's edit of any host note makes it theirs, authoritative and off-limits to the AI."""

    def setUp(self):
        with kb._db() as c:
            c.execute("DELETE FROM note_artifacts")
            c.execute("DELETE FROM host_notes")

    def _n(self, nid):
        return [n for n in kb.host_notes() if n["id"] == nid][0]

    def test_person_edits_ai_internet_note_and_becomes_author(self):
        """Editing an AI note on an external IP (no subject sent) keeps its subject and makes the editor its author.
        REQ: STO-21"""
        nid = kb.add_host_note({"subject": "ip:8.8.8.8"}, "Google DNS", "role", author="ai", model="m1", via="event reviewer")
        kb.add_host_note({}, "Google public resolver, expected", "baseline", author="user:dan", via="dashboard", note_id=nid)
        n = self._n(nid)
        self.assertEqual((n["subject"], n["author"], n["text"], n["category"], n["model"]),
                         ("ip:8.8.8.8", "user:dan", "Google public resolver, expected", "baseline", ""))

    def test_ai_may_not_change_or_delete_person_edited_note(self):
        """After a person's edit the AI can neither update nor delete the note (artifact and domain notes alike).
        REQ: STO-21"""
        for subj in ("art:dns:evil.example", "dom:example.org"):
            nid = kb.add_host_note({"subject": subj}, "[ioc:dns:x] MALICIOUS", "risk", author="ai")
            kb.add_host_note({}, "Checked: benign", "risk", author="user:dan", note_id=nid)
            with self.assertRaises(ValueError):
                kb.add_host_note({"subject": subj}, "AI again", "risk", author="ai", note_id=nid)
            r = kb.put({"model": "m", "host_notes_delete": [nid]})
            self.assertEqual(r["host_notes_deleted"], 0)
            self.assertEqual(self._n(nid)["text"], "Checked: benign")

    def test_person_note_is_authoritative_for_research(self):
        """Edited notes count as a person's (authoritative) wherever the AI is given notes.
        REQ: STO-21"""
        import corr_llm
        nid = kb.add_host_note({"subject": "dom:example.net"}, "cdn", author="ai")
        self.assertFalse(corr_llm._human(self._n(nid)))
        kb.add_host_note({}, "our CDN", author="user:dan", via="dashboard", note_id=nid)
        self.assertTrue(corr_llm._human(self._n(nid)))

    def test_ai_still_updates_its_own_unreviewed_notes(self):
        """The guard does not stop the AI updating its own notes.
        REQ: STO-21"""
        nid = kb.add_host_note({"subject": "ip:1.1.1.1"}, "a", author="ai")
        kb.add_host_note({"subject": "ip:1.1.1.1"}, "b", author="ai", note_id=nid)
        self.assertEqual(self._n(nid)["text"], "b")


if __name__ == "__main__":
    unittest.main()
