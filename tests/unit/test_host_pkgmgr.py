#!/usr/bin/env python3
"""Host findings: package-manager exemption for sensitive-file changes is not granted by process name alone."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import hosts  # noqa: E402


class TestPackageManagerExemption(unittest.TestCase):
    def test_name_and_system_path_required(self):
        """A file change by dpkg/apt under /usr/bin is a package install; a binary named apt in /tmp, /dev/shm or $HOME
        is reported as a sensitive-file finding.
        REQ: POS-24"""
        with mock.patch.object(hosts, "PKG_PROCS", {"dpkg", "apt"}):
            self.assertTrue(hosts.is_package_manager("/usr/bin/dpkg"))
            self.assertTrue(hosts.is_package_manager("/usr/bin/apt"))
            for bad in ("/tmp/apt", "/dev/shm/dpkg", "/home/eve/bin/apt", "apt", "", None, "/usr/bin/bash"):
                self.assertFalse(hosts.is_package_manager(bad), bad)
            ev = {"_source": {"@timestamp": "2027-01-01T00:00:00Z", "host": {"name": "web1"}, "event": {"action": "modification"},
                              "file": {"path": "/etc/sudoers"}, "process": {"executable": "/tmp/apt"}, "user": {"name": "root"}}}
            with mock.patch.object(hosts, "SENSITIVE", ["/etc/sudoers*"]), \
                 mock.patch.object(hosts, "q", lambda *a, **k: {"hits": {"hits": [ev]}}):
                files = hosts.file_events(60)
            self.assertFalse(files[0]["package_manager"])
            keys = [k for k, _, _ in hosts.findings({"files": files}, {}, nightly=False)]
            self.assertIn("file|web1|/etc/sudoers", keys)


if __name__ == "__main__":
    unittest.main()
