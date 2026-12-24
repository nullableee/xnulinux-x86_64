#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure fixtures for qemu-stage-break.py; never start QEMU or GDB."""
import importlib.util
import hashlib
import stat
import sys
from pathlib import Path
import tempfile
import unittest

sys.dont_write_bytecode = True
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

    def test_ramdisk_opt_in_and_stop(self):
        self.assertEqual(stage.select_stage_mode(False,None),("--real","_i386_vm_init"))
        self.assertEqual(stage.select_stage_mode(False,"_IOFindBSDRoot"),("--real","_IOFindBSDRoot"))
        self.assertEqual(stage.select_stage_mode(True,None),("--real-ramdisk","_vfs_mountroot"))
        self.assertEqual(stage.select_stage_mode(True,"_vfs_mountroot"),("--real-ramdisk","_vfs_mountroot"))
        with self.assertRaises(RuntimeError): stage.select_stage_mode(True,"_bsd_init")
        code=stage.gdb_commands(Path("/tmp/example/gdb.sock"),0xffffff8000400000,[],
                ramdisk=(0xffffff8000500000,0xffffff8000501000))
        self.assertIn("if $cs != 8",code)
        self.assertIn('printf "XNUSTAGE:RAMDISK_ROOTDEV 0x%08x\\n", *(unsigned int*)0xffffff8000500000',code)
        self.assertIn('printf "XNUSTAGE:RAMDISK_ROOTVNODE 0x%016llx\\n", *(unsigned long long*)0xffffff8000501000',code)
        self.assertEqual(code.splitlines().count("continue"),1)
        self.assertNotIn("detach",code)
        self.assertNotIn("quit",code)
        with self.assertRaises(RuntimeError): stage.gdb_commands(Path("/tmp/example/gdb.sock"),0xffffff8000400000,[],ramdisk=(0,8))

    def test_ramdisk_pre_mount_verdict(self):
        log=["XNUSMOKE:REAL_DISK_FIXTURE_BEGIN",stage.SECTOR_PROOF,"xnu log: BSD root: md0, major 27, minor 0"]
        debug="XNUSTAGE:RAMDISK_ROOTDEV 0x1b000000\nXNUSTAGE:RAMDISK_ROOTVNODE 0x0000000000000000\n"
        witness=stage.ramdisk_stage_evidence("\n".join(log),debug)
        self.assertEqual(witness["major"],27)
        self.assertEqual(witness["rootdev"],0x1b000000)
        self.assertEqual(witness["sector_proof_bytes"],1024)
        self.assertTrue(witness["before_mount"])
        for i in range(len(log)):
            with self.assertRaises(RuntimeError): stage.ramdisk_stage_evidence("\n".join(log[:i]+log[i+1:]),debug)
        for changed in (log[::-1], log+[log[1]], log+["xnu log: BSD root: disk0, major 4, minor 0"],
                        log+["xnu log: panic: LINUX64: unhandled fault"],log+["Kernel panic - not syncing: error"],
                        log+["xnu: bounded RAMDISK rejected (-22)"],log+["XNUSMOKE:REAL_LOAD_RETURN errno=0"],
                        log+["XNUSMOKE:REAL_LIVE phase=24 dropped=1"]):
            with self.assertRaises(RuntimeError): stage.ramdisk_stage_evidence("\n".join(changed),debug)
        for changed in (debug.replace("1b000000","1b000001"),debug.replace("1b000000","1a000000"),
                        debug.replace("0000000000000000","ffffff8000100000"),""):
            with self.assertRaises(RuntimeError): stage.ramdisk_stage_evidence("\n".join(log),changed)

    def test_exact_synthetic_ramdisk_archive(self):
        kernel=b"public dummy kernel"; digest=hashlib.sha256(kernel).hexdigest()
        pattern=bytes((i*37 + (i//512)*11 + 0x5a)&255 for i in range(65536))
        def make(path,names,disk=pattern,mode=stat.S_IFREG|0o400):
            blob=bytearray()
            for i,name in enumerate(names+["TRAILER!!!"],1):
                content=kernel if name=="lib/firmware/xnulinux-hosted-real.kernel" else disk if name==stage.RAMDISK_FILE else b""
                rawname=name.encode()+b"\0"
                fields=(i,mode if name==stage.RAMDISK_FILE else stat.S_IFREG|0o400,0,0,1,0,len(content),0,0,0,0,len(rawname),0)
                blob+=b"070701"+b"".join(f"{v:08x}".encode() for v in fields)+rawname
                blob+=bytes((-len(blob))%4);blob+=content;blob+=bytes((-len(blob))%4)
            path.write_bytes(blob+bytes((-len(blob))%512))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"initramfs"; names=sorted(stage.RAMDISK_ENTRIES)
            make(p,names); self.assertEqual(stage.check_ramdisk_initramfs(p,digest)["sha256"],hashlib.sha256(pattern).hexdigest())
            for malformed in (names[:-1], names+["/dev/sda"], names+[stage.RAMDISK_FILE], [n for n in names if n!=stage.RAMDISK_MARKER]):
                make(p,malformed)
                with self.assertRaises(RuntimeError): stage.check_ramdisk_initramfs(p,digest)
            for data,mode in ((pattern[:-1],stat.S_IFREG|0o400),(b"z"+pattern[1:],stat.S_IFREG|0o400),
                              (pattern,stat.S_IFREG|0o600),(pattern,stat.S_IFBLK|0o400)):
                make(p,names,data,mode)
                with self.assertRaises(RuntimeError): stage.check_ramdisk_initramfs(p,digest)
            make(p,names)
            with self.assertRaises(RuntimeError): stage.check_ramdisk_initramfs(p,"0"*64)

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
