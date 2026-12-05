"""Unit tests for the note filters: the API gives each note what the 'Written by' / review / category filters need, and the
dashboard wires the filter into every note list (host card, artifact popover, DNS / TLS / IP lists, event notes)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402

import kb  # noqa: E402

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "dashboard", "app", "static", "kbnotes.js")


class NoteFilters(unittest.TestCase):
    def setUp(self):
        with kb._db() as c:
            c.execute("DELETE FROM host_notes")
            c.execute("DELETE FROM note_artifacts")

    def test_notes_carry_author_model_status_category(self):
        """Host and internet notes return author, model, via, status and category, so the list can be filtered by who wrote them.
        REQ: STO-19
        """
        kb.add_host_note({"subject": "ip:10.20.30.9"}, "Backup server.", "role", author="user:dan")
        kb.add_host_note({"subject": "ip:10.20.30.9"}, "Runs rsync nightly.", "behavior", author="ai", model="syn-reviewer-flash", via="event reviewer")
        kb.add_host_note({"subject": "ip:10.20.30.9"}, "[profile:ip] counted.", "behavior", author="netmon", via="correlation profile")
        ns = kb.host_notes(["ip:10.20.30.9"])
        self.assertEqual(sorted((n["author"], n["model"] or "") for n in ns), [("ai", "syn-reviewer-flash"), ("netmon", ""), ("user:dan", "")])
        for n in ns:
            for k in ("category", "status", "via"):
                self.assertIn(k, n)
        kb.add_host_note({"subject": "dom:example.com"}, "CDN.", author="ai", model="qwen4-35b-a3b", via="event research")
        row = [r for r in kb.dns_notes() if r["domain"] == "example.com"][0]
        self.assertEqual((row["notes"][0]["author"], row["notes"][0]["model"]), ("ai", "qwen4-35b-a3b"))

    def test_every_note_list_has_the_author_filter(self):
        """kbnotes.js mounts the filter on the host card and the 📝 popover, narrows the DNS / TLS / IP lists by author, filters event
        notes by person, and labels Syn-written notes 'Syn' (the internal author id is never shown).
        REQ: STO-19
        """
        src = open(JS, encoding="utf-8").read()
        self.assertGreaterEqual(src.count("mountNoteFilter("), 2)  # host card + popover
        for needle in ('class="kbf-a"', 'class="kbf-na"', 'class="sn-f"', '"⚠️ Every event on a host"', 'sn-x', "narrow(d.ips", "narrow(dd.domains", "narrow(cd.certs",
                       'label="✨ AI"', 'label="👤 People"', "Syn correlation profile", "⚙️ Syn"):
            self.assertIn(needle, src)


if __name__ == "__main__":
    unittest.main()
