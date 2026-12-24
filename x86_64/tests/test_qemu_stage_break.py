#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure fixtures for qemu-stage-break.py; never start QEMU or GDB."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/qemu-stage-break.py"
spec = importlib.util.spec_from_file_location("stage_break", SCRIPT)
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)

class StageBreak(unittest.TestCase):
    def setUp(self):
        self.symbols = stage.symbol_map(
            "_i386_vm_init T ffffff8000582d30 0\n"
            "_machine_info S ffffff8000ec0808 0\n"
            "_dup T ffffff8000200000 0\n_dup T ffffff8000300000 0\n"
            "_wrong T 1000 0\n")

    def test_exact_lookup(self):
        self.assertEqual(stage.resolve(self.symbols, "_i386_vm_init", True), 0xffffff8000582d30)
        for name in ("_dup", "_wrong", "_machine_info", "_absent"):
            with self.assertRaises(RuntimeError):
                stage.resolve(self.symbols, name, True)

    def test_expectations(self):
        self.assertEqual(stage.parse_expect("_machine_info+8=1", self.symbols),
                         ("_machine_info+8=1", 0xffffff8000ec0810, 1))
        for bad in ("_machine_info+1=1", "_machine_info+257=1", "_machine_info=4294967296",
                    "_i386_vm_init=1", "_machine_info;quit=1"):
            with self.assertRaises(RuntimeError):
                stage.parse_expect(bad, self.symbols)

    def test_gdb_has_no_release_after_breakpoint(self):
        cmd = stage.gdb_commands(Path("/tmp/example/gdb.sock"), 0xffffff8000582d30, [])
        self.assertIn("hbreak *0xffffff8000582d30", cmd)
        self.assertIn("XNUSTAGE:BREAKPOINT_REACHED", cmd)
        self.assertEqual(cmd.splitlines().count("continue"), 1)
        self.assertNotIn("detach", cmd)
        self.assertNotIn("quit", cmd)
        with self.assertRaises(RuntimeError):
            stage.gdb_commands(Path("/tmp/x\nquit"), 0xffffff8000582d30, [])

    def test_read_only_words(self):
        words = stage.parse_read("_machine_info+8:3", self.symbols, 4)
        quads = stage.parse_read("_machine_info+8:2", self.symbols, 8)
        self.assertEqual(words, ("_machine_info+8:3", 0xffffff8000ec0810, 4, 3))
        self.assertEqual(quads, ("_machine_info+8:2", 0xffffff8000ec0810, 8, 2))
        command = stage.gdb_commands(Path("/tmp/example/gdb.sock"), 0xffffff8000582d30,
                                     [], [words, quads])
        self.assertIn("x/3wx 0xffffff8000ec0810", command)
        self.assertIn("x/2gx 0xffffff8000ec0810", command)
        self.assertLess(command.index("x/2gx"), command.index("XNUSTAGE:BREAKPOINT_REACHED"))
        self.assertEqual(command.splitlines().count("continue"), 1)
        self.assertNotIn("detach", command)
        self.assertNotIn("quit", command)
        for bad in ("_machine_info:0", "_machine_info:65", "_machine_info+2",
                    "_machine_info+4096", "_machine_info+4064:16",
                    "_i386_vm_init", "_machine_info;quit"):
            with self.assertRaises(RuntimeError):
                stage.parse_read(bad, self.symbols, 8)

    def test_marker_exact(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "gdb.log"
            p.write_text("echo XNUSTAGE:BREAKPOINT_REACHED\\n\n")
            self.assertIsNone(stage.read_marker(p))
            p.write_text("Thread hit breakpoint\nXNUSTAGE:BREAKPOINT_REACHED\n(gdb) ")
            self.assertEqual(stage.read_marker(p), "XNUSTAGE:BREAKPOINT_REACHED")

    def test_qmp_destroys_before_debugger_release(self):
        events = []
        class VM:
            returncode = None
            def poll(self):
                return self.returncode
            def wait(self, timeout):
                events.append("wait-vm")
                self.returncode = 0
            def terminate(self):
                events.append("terminate-vm")
            def kill(self):
                events.append("kill-vm")
        class QMP:
            def command(self, name, arguments=None):
                events.append(name)
                return {"running": False} if name == "query-status" else {}
            def close(self):
                events.append("close-qmp")
        vm = VM()
        result = stage.stop_and_destroy(vm, QMP(), None)
        self.assertFalse(result["status_after_stop"]["running"])
        self.assertEqual(vm.returncode, 0)
        self.assertEqual(events, ["query-status", "stop", "query-status",
                                  "human-monitor-command", "quit", "wait-vm", "close-qmp"])

    def test_qmp_failure_still_waits_for_exact_child(self):
        events = []
        class VM:
            returncode = None
            def poll(self):
                return self.returncode
            def wait(self, timeout):
                events.append("wait-vm")
                self.returncode = -15
            def terminate(self):
                events.append("terminate-vm")
        class BrokenQMP:
            def command(self, name, arguments=None):
                raise OSError("broken")
            def close(self):
                events.append("close-qmp")
        vm = VM()
        result = stage.stop_and_destroy(vm, BrokenQMP(), None)
        self.assertEqual(vm.returncode, -15)
        self.assertIn("cleanup_error", result)
        self.assertEqual(events, ["terminate-vm", "wait-vm", "close-qmp"])

if __name__ == "__main__":
    unittest.main()
