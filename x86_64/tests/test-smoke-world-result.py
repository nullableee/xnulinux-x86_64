#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test actual smoke guest errno/module/unload verdict and shell log validator.

Extract the guest's verdict functions and synthetic-world block verbatim.
All module, sysfs, trace I/O and reboot operations are mocked: never load or
unload any real module. Run only the shell script's post-QEMU validator, on
fixture logs, to ensure missing or contradictory evidence can't pass.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
guest = (root / "tests/qemu-smoke-init.c").read_text()
shell = (root / "scripts/qemu-smoke.sh").read_text()


def function(start_text):
    start = guest.index(start_text)
    return guest[start:guest.index("\n}", start) + 2]


helpers = "\n".join(function(prefix) for prefix in (
    "static int xnu_module_present(",
    "static int world_load_matches(",
))
start = guest.index('    int abort_expected = access("/xnulinux-smoke-world-abort"')
end = guest.index("    end_guest(1);", start) + len("    end_guest(1);")
verdict = "static void fixture_world(void) {\n    int err;\n" + guest[start:end] + "\n}"

prologue = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { ABORT_MODE = 1, RETURN_MODE = 2, RNG_INVALID = 4, CLOCK_INVALID = 8, AES_INVALID = 16, DISK_TEST = 32, DISK_PRESENT = 64, DISK_INVALID = 128 };
enum { TRACE_GOOD, TRACE_PRIVATE, TRACE_MISSING, TRACE_PRIVATE_MISSING, TRACE_RNG_INVALID, TRACE_CLOCK_INVALID, TRACE_AES_INVALID, TRACE_DISK, TRACE_DISK_INVALID };
static const char good_trace[] =
    "site tag done a1=0x585301\nsite tag done a1=0x585302\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nxnu log: XNUSMOKE LOG OK\n";
static const char private_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n";
static const char private_missing_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nsite tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nxnu log: XNUSMOKE LOG OK\n";
static const char missing_trace[] = "site tag done a1=0x585301\n";
static const char rng_invalid_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n"
    "site tag done a1=0x585309\nxnu: bounded RANDOM rejected (-22)\n";
static const char clock_invalid_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n"
    "site tag done a1=0x585309\nxnu: bounded WALLCLOCK rejected (-22)\n";
static const char aes_invalid_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n"
    "site tag done a1=0x585309\nxnu: bounded AES rejected (-22)\n";
static const char disk_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n"
    "site tag done a1=0x58530b\n";
static const char disk_invalid_trace[] =
    "site tag done a1=0x585300\nsite tag done a1=0x585301\n"
    "site tag done a1=0x585302\nxnu log: XNUSMOKE LOG OK\n"
    "site tag done a1=0x585304\nsite tag done a1=0x585305\nsite tag done a1=0x585308\nsite tag done a1=0x58530a\nsite tag done a1=0x585303\n"
    "site tag done a1=0x58530b\nsite tag done a1=0x585309\nxnu: bounded RAMDISK rejected (-22)\n";
static const char *variants[] = {good_trace, private_trace, missing_trace, private_missing_trace, rng_invalid_trace, clock_invalid_trace, aes_invalid_trace, disk_trace, disk_invalid_trace};

struct scenario {
    int mode, private_stack, load_err, initial_present, unload_err, post_present, trace;
    int success, deletes;
};
static struct scenario config;
static int module_present, result;
static unsigned loads, deletes, reads;
static char output[32768];
static size_t used;
static jmp_buf done;

static int fake_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(output + used, sizeof(output) - used, fmt, ap);
    va_end(ap);
    assert(n >= 0 && (size_t)n < sizeof(output) - used);
    used += (size_t)n;
    return n;
}
static int fake_puts(const char *line) { return fake_printf("%s\n", line); }

static int fake_access(const char *path, int mode) {
    if (strcmp(path, "/sys/module/xnu_x86") == 0) {
        assert(mode == F_OK);
        if (module_present == 1) return 0;
        errno = module_present == 0 ? ENOENT : EACCES;
        return -1;
    }
    assert(mode == R_OK);
    int exists = 0;
    if (strcmp(path, "/xnulinux-smoke-world-abort") == 0) exists = config.mode & ABORT_MODE;
    else if (strcmp(path, "/xnulinux-smoke-world-return") == 0) exists = config.mode & RETURN_MODE;
    else if (strcmp(path, "/xnulinux-smoke-world-private-stack") == 0) exists = config.private_stack;
    else if (strcmp(path, "/xnulinux-smoke-world-rng-invalid") == 0) exists = config.mode & RNG_INVALID;
    else if (strcmp(path, "/xnulinux-smoke-world-clock-invalid") == 0) exists = config.mode & CLOCK_INVALID;
    else if (strcmp(path, "/xnulinux-smoke-world-aes-invalid") == 0) exists = config.mode & AES_INVALID;
    else if (strcmp(path, "/xnulinux-smoke-world-disk-invalid") == 0) exists = config.mode & DISK_INVALID;
    else if (strcmp(path, "/xnulinux-smoke-world-disk-test") == 0) exists = config.mode & DISK_TEST;
    else if (strcmp(path, "/xnulinux-smoke-ramdisk") == 0) exists = config.mode & DISK_PRESENT;
    else assert(0);
    if (!exists) { errno = ENOENT; return -1; }
    return 0;
}
static int load(const char *file, const char *params) {
    assert(!loads && strcmp(file, "/xnu_x86.ko") == 0 &&
           strstr(params, "image=xnulinux-smoke-world.kernel"));
    assert(!!strstr(params, "smoke_ramdisk=1") == !!(config.mode & DISK_PRESENT));
    ++loads;
    module_present = config.initial_present;
    return config.load_err;
}
static long fake_syscall(long number, ...) {
    assert(number == SYS_delete_module);
    va_list ap;
    va_start(ap, number);
    const char *name = va_arg(ap, const char *);
    int flags = va_arg(ap, int);
    va_end(ap);
    /* Exactly O_NONBLOCK; no force unload or unrelated module. */
    assert(strcmp(name, "xnu_x86") == 0 && flags == O_NONBLOCK);
    assert((config.mode & RETURN_MODE) && !(config.mode & ABORT_MODE) && config.load_err == 0 && module_present == 1);
    ++deletes;
    if (config.unload_err) { errno = config.unload_err; return -1; }
    module_present = config.post_present;
    return 0;
}
static int fake_open(const char *name, int flags, ...) {
    assert(strcmp(name, "/home/spotlight/xnu-boot.log") == 0 &&
           flags == (O_RDONLY | O_CLOEXEC));
    return 12;
}
static ssize_t fake_read(int fd, void *buf, size_t count) {
    assert(fd == 12);
    const char *trace = variants[config.trace];
    size_t n = strlen(trace);
    assert(n <= count);
    memcpy(buf, trace, n);
    ++reads;
    return (ssize_t)n;
}
static int fake_close(int fd) { assert(fd == 12); return 0; }
static int fake_usleep(useconds_t us) { assert(us == 100000); return 0; }
static _Noreturn void end_guest(int success) {
    result = !!success;
    fake_puts(success ? "XNUSMOKE:PASS" : "XNUSMOKE:FAIL");
    longjmp(done, 1);
}

#define access fake_access
#define syscall fake_syscall
#define open fake_open
#define read fake_read
#define close fake_close
#define usleep fake_usleep
#define printf fake_printf
#define puts fake_puts
'''

tests = r'''
#undef puts
#undef printf
static int has(const char *marker) { return strstr(output, marker) != NULL; }

static void run(const struct scenario *s) {
    config = *s;
    module_present = result = 0;
    loads = deletes = reads = 0;
    used = 0;
    output[0] = 0;
    if (setjmp(done) == 0) fixture_world();
    if (result != s->success || deletes != (unsigned)s->deletes) {
        fprintf(stderr, "mode=%d errno=%d present=%d unload=%d post=%d trace=%d\n%s",
            s->mode, s->load_err, s->initial_present, s->unload_err, s->post_present, s->trace, output);
        abort();
    }
    int invalid_count = !!(s->mode & RNG_INVALID) + !!(s->mode & CLOCK_INVALID) + !!(s->mode & AES_INVALID) + !!(s->mode & DISK_INVALID);
    if ((s->mode & (ABORT_MODE|RETURN_MODE)) == (ABORT_MODE|RETURN_MODE) ||
        invalid_count > 1 || (invalid_count && (!(s->mode & ABORT_MODE) || !s->private_stack)) ||
        ((s->mode & DISK_PRESENT) && !(s->mode & DISK_TEST)) ||
        ((s->mode & DISK_TEST) && !s->private_stack) ||
        ((s->mode & DISK_INVALID) && (!(s->mode & DISK_TEST) || !(s->mode & DISK_PRESENT)))) {
        assert(!loads && has("XNUSMOKE:FAIL") && !has("XNUSMOKE:WORLD_COMPLETE"));
        return;
    }
    assert(loads == 1 && has("XNUSMOKE:WORLD_BEGIN") && has("XNUSMOKE:WORLD_LOAD_RETURN"));
    if (result) {
        assert(module_present == 0);
        assert(has("XNUSMOKE:PASS") && has("XNUSMOKE:WORLD_UNLOADED") && has("XNUSMOKE:WORLD_COMPLETE"));
        if (s->mode & ABORT_MODE)
            assert(has("XNUSMOKE:WORLD_ABORT_ECANCELED") && !has("XNUSMOKE:WORLD_RETURN_OK"));
        else
            assert(has("XNUSMOKE:WORLD_RETURN_OK") && !has("XNUSMOKE:WORLD_ABORT_ECANCELED"));
        if (s->private_stack) assert(has("XNUSMOKE:PRIVATE_STACK_BEGIN"));
    } else {
        assert(has("XNUSMOKE:FAIL") && !has("XNUSMOKE:WORLD_COMPLETE") &&
               !has("XNUSMOKE:WORLD_UNLOADED"));
    }
}

int main(void) {
    int errors[] = {0, ECANCELED, EIO, ENOENT, -ECANCELED};
    for (int abort_expected = 0; abort_expected <= 1; ++abort_expected)
        for (unsigned e = 0; e < sizeof(errors)/sizeof(errors[0]); ++e)
            for (int present = -1; present <= 2; ++present)
                assert(world_load_matches(abort_expected, errors[e], present) ==
                    (abort_expected ? errors[e] == ECANCELED && present == 0 :
                                      errors[e] == 0 && present == 1));

    static const struct scenario cases[] = {
        {ABORT_MODE, 0, ECANCELED, 0, 0, 0, TRACE_GOOD, 1, 0},
        {ABORT_MODE, 1, ECANCELED, 0, 0, 0, TRACE_PRIVATE, 1, 0},
        {RETURN_MODE, 0, 0, 1, 0, 0, TRACE_GOOD, 1, 1},
        {RETURN_MODE, 1, 0, 1, 0, 0, TRACE_PRIVATE, 1, 1},
        {ABORT_MODE, 0, 0, 0, 0, 0, TRACE_GOOD, 0, 0},
        {ABORT_MODE, 0, ECANCELED, 1, 0, 0, TRACE_GOOD, 0, 0},
        {ABORT_MODE, 0, ECANCELED, -1, 0, 0, TRACE_GOOD, 0, 0},
        {ABORT_MODE, 0, ENOENT, 0, 0, 0, TRACE_GOOD, 0, 0},
        {RETURN_MODE, 0, 0, 0, 0, 0, TRACE_GOOD, 0, 0},
        {RETURN_MODE, 0, 0, -1, 0, 0, TRACE_GOOD, 0, 0},
        {RETURN_MODE, 0, ECANCELED, 1, 0, 0, TRACE_GOOD, 0, 0},
        {RETURN_MODE, 0, 0, 1, EBUSY, 1, TRACE_GOOD, 0, 1},
        {RETURN_MODE, 0, 0, 1, 0, 1, TRACE_GOOD, 0, 1},
        {RETURN_MODE, 0, 0, 1, 0, -1, TRACE_GOOD, 0, 1},
        {RETURN_MODE, 0, 0, 1, 0, 0, TRACE_MISSING, 0, 0},
        {ABORT_MODE, 0, ECANCELED, 0, 0, 0, TRACE_MISSING, 0, 0},
        {RETURN_MODE, 1, 0, 1, 0, 0, TRACE_PRIVATE_MISSING, 0, 0},
        {ABORT_MODE, 1, ECANCELED, 0, 0, 0, TRACE_PRIVATE_MISSING, 0, 0},
        {ABORT_MODE | RETURN_MODE, 0, 0, 0, 0, 0, TRACE_GOOD, 0, 0},
        {ABORT_MODE | RNG_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_RNG_INVALID, 1, 0},
        {ABORT_MODE | CLOCK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_CLOCK_INVALID, 1, 0},
        {ABORT_MODE | RNG_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_PRIVATE, 0, 0},
        {ABORT_MODE | CLOCK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_RNG_INVALID, 0, 0},
        {ABORT_MODE | RNG_INVALID, 0, ECANCELED, 0, 0, 0, TRACE_RNG_INVALID, 0, 0},
        {ABORT_MODE | RNG_INVALID | CLOCK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_RNG_INVALID, 0, 0},
        {ABORT_MODE | AES_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_AES_INVALID, 1, 0},
        {ABORT_MODE | AES_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_PRIVATE, 0, 0},
        {ABORT_MODE | AES_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_CLOCK_INVALID, 0, 0},
        {ABORT_MODE | RNG_INVALID | AES_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_AES_INVALID, 0, 0},
        {RETURN_MODE | DISK_TEST | DISK_PRESENT, 1, 0, 1, 0, 0, TRACE_DISK, 1, 1},
        {RETURN_MODE | DISK_TEST, 1, 0, 1, 0, 0, TRACE_DISK, 1, 1},
        {ABORT_MODE | DISK_TEST | DISK_PRESENT | DISK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_DISK_INVALID, 1, 0},
        {RETURN_MODE | DISK_TEST | DISK_PRESENT, 1, 0, 1, 0, 0, TRACE_PRIVATE, 0, 0},
        {RETURN_MODE | DISK_PRESENT, 1, 0, 1, 0, 0, TRACE_DISK, 0, 0},
        {RETURN_MODE | DISK_TEST, 0, 0, 1, 0, 0, TRACE_DISK, 0, 0},
        {ABORT_MODE | DISK_TEST | DISK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_DISK_INVALID, 0, 0},
        {ABORT_MODE | DISK_TEST | DISK_PRESENT | DISK_INVALID, 1, ECANCELED, 0, 0, 0, TRACE_DISK, 0, 0},
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) run(&cases[i]);
    puts("PASS: actual guest errno/presence verdict, non-forced unload, trace and cleanup markers");
    return 0;
}
'''

# Run only the post-QEMU synthetic serial validator from the real script.
serial_start = shell.rfind("if (( rc != 0 )); then", 0, shell.index("# ENOENT alone"))
if serial_start < 0:
    raise SystemExit("Cannot find synthetic shell validator")
serial_validator = 'set -euo pipefail\nlog=$1\nworld=$2\nprivate_stack=$3\nrc=$4\ninvalid_bounce=${5:-none}\ndisk_test=${6:-none}\nsyscall_msr=${7:-0}\nwork=${log%/*}\n' + shell[serial_start:]

common_lines = [
    "XNUSMOKE:FKI_READY",
    "xnu86: cannot load xnulinux-smoke-absent.kernel from firmware (-2)",
    "XNUSMOKE:LOADER_ENOENT",
    "XNUSMOKE:WORLD_BEGIN",
    "site tag done a1=0x585301",
    "site tag done a1=0x585302",
    "site tag done a1=0x585304",
    "site tag done a1=0x585305",
    "site tag done a1=0x585308",
    "site tag done a1=0x58530a",
    "upcall#4 call=810 ret=0xffffff8000200350 a1=0xf4240 a2=0x0",
    "upcall#5 call=811 ret=0xffffff8000200370 a1=0x1 a2=0x0",
    "upcall#6 call=822 ret=0xffffff8000200400 a1=0x1 a2=0x0",
    "upcall#7 call=822 ret=0xffffff8000200410 a1=0xff8 a2=0x0",
    "upcall#8 call=812 ret=0xffffff8000200420 a1=0x10 a2=0x0",
    "upcall#9 call=845 ret=0xffffff8000200420 a1=0x10 a2=0x4",
    "upcall#10 call=845 ret=0xffffff8000200420 a1=0x110 a2=0x4",
    "upcall#11 call=845 ret=0xffffff8000200420 a1=0x18 a2=0x4",
    "upcall#12 call=845 ret=0xffffff8000200420 a1=0x118 a2=0x4",
    "upcall#13 call=845 ret=0xffffff8000200420 a1=0x20 a2=0x4",
    "upcall#14 call=845 ret=0xffffff8000200420 a1=0x120 a2=0x4",
    "upcall#15 call=845 ret=0xffffff8000200420 a1=0x10 a2=0x1",
    "upcall#16 call=845 ret=0xffffff8000200420 a1=0x110 a2=0x1",
    "xnu log: XNUSMOKE LOG OK",
    "XNUSMOKE:WORLD_UNLOADED",
    "XNUSMOKE:WORLD_COMPLETE",
    "XNUSMOKE:PASS",
]
abort_lines = [
    "xnu86: vstart returned 1",
    "xnu: panic: XNUSMOKE synthetic abort after two tags",
    "XNUSMOKE:WORLD_LOAD_RETURN errno=125",
    "XNUSMOKE:WORLD_ABORT_ECANCELED",
]
return_lines = [
    "xnu86: vstart returned 0",
    "XNUSMOKE:WORLD_LOAD_RETURN errno=0",
    "XNUSMOKE:WORLD_RETURN_OK",
]
private_lines = [
    "XNUSMOKE:PRIVATE_STACK_BEGIN",
    "site tag done a1=0x585300",
    "site tag done a1=0x585303",
]


with tempfile.TemporaryDirectory(prefix="xnu-smoke-world-verdict.") as td:
    work = Path(td)
    src = work / "probe.c"
    exe = work / "probe"
    src.write_text(prologue + helpers + "\n" + verdict + "\n" + tests)
    subprocess.run(
        shlex.split(os.environ.get("CC", "cc")) + [
            "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=undefined", "-fno-sanitize-recover=all",
            str(src), "-o", str(exe),
        ], check=True,
    )
    subprocess.run([str(exe)], check=True)

    def verify(lines, mode, private, success, rc=0, invalid="none", disk="none", msr=False):
        log = work / "serial.log"
        log.write_bytes(("\r\n".join(lines) + "\r\n").encode())
        verdict = subprocess.run(
            ["bash", "-c", serial_validator, "--", str(log), mode, str(int(private)), str(rc), invalid, disk, str(int(msr))],
            text=True, capture_output=True,
        )
        if (verdict.returncode == 0) != success:
            raise AssertionError((lines, mode, private, verdict.returncode, verdict.stdout, verdict.stderr))

    for mode, extra in (("abort", abort_lines), ("return", return_lines)):
        for private in (False, True):
            lines = common_lines + extra + (private_lines if private else [])
            verify(lines, mode, private, True)
            # Every required line, including explicit unload, errno and
            # private-control/completion markers, must actually be present.
            for missing in lines:
                verify([line for line in lines if line != missing], mode, private, False)
            verify(lines, mode, private, False, rc=7)
            errno_line = next(line for line in lines if "WORLD_LOAD_RETURN" in line)
            verify([line + "0" if line == errno_line else line for line in lines],
                   mode, private, False)
            verify(lines + ["XNUSMOKE synthetic register check FAILED"], mode, private, False)

    msr_markers = ["site tag done a1=0x58530c", "XNUSMOKE:LINUX_MSR_RESTORED"]
    lines = common_lines + return_lines + private_lines + msr_markers
    verify(lines, "return", True, True, msr=True)
    for missing in msr_markers:
        verify([line for line in lines if line != missing], "return", True, False, msr=True)

    for kind, call, length, arg2, reason in (("rng",822,"ff9","0","RANDOM"),("clock",812,"f","0","WALLCLOCK"),("aes",845,"10","21","AES")):
        lines = common_lines + private_lines + [line for line in abort_lines if "panic:" not in line] + [
            "site tag done a1=0x585309", f"upcall#99 call={call} ret=0xffffff8000200500 a1=0x{length} a2=0x{arg2}",
            f"xnu: bounded {reason} rejected (-22)",
        ]
        verify(lines,"abort",True,True,invalid=kind)
        for missing in lines:
            verify([line for line in lines if line != missing],"abort",True,False,invalid=kind)
        verify(lines,"abort",True,False,invalid="clock" if kind == "rng" else "rng")
        verify(lines + ["xnu: panic: XNUSMOKE synthetic abort after two tags"],"abort",True,False,invalid=kind)
        verify(lines + ["XNUSMOKE synthetic register check FAILED"],"abort",True,False,invalid=kind)
    disk_absent = ["XNUSMOKE:DISK_TEST_BEGIN", "site tag done a1=0x58530b",
        "upcall#40 call=995 ret=0xffffff8000200500 a1=0x8 a2=0x0",
        "upcall#41 call=994 ret=0xffffff8000200500 a1=0x0 a2=0x200",
        "upcall#42 call=994 ret=0xffffff8000200500 a1=0xffffffffffffffff a2=0x1"]
    disk_present = disk_absent + ["xnu: synthetic read-only smoke ramdisk registered (65536 bytes)"] + [
        f"upcall#{i+43} call=994 ret=0xffffff8000200500 a1=0x{off} a2=0x{size}" for i, (off, size) in
        enumerate((("fe00","200"),("1ff","3"),("10000","1"),("ffff","2")))]
    for kind, disk_lines in (("present", disk_present), ("absent", disk_absent)):
        lines = common_lines + private_lines + return_lines + disk_lines
        verify(lines, "return", True, True, disk=kind)
        for missing in lines:
            verify([line for line in lines if line != missing], "return", True, False, disk=kind)
        if kind == "absent":
            verify(lines + ["xnu: synthetic read-only smoke ramdisk registered (65536 bytes)"], "return", True, False, disk=kind)
    lines = common_lines + private_lines + [line for line in abort_lines if "panic:" not in line] + disk_present + [
        "site tag done a1=0x585309", "upcall#99 call=994 ret=0xffffff8000200500 a1=0x0 a2=0x201",
        "xnu: bounded RAMDISK rejected (-22)"]
    verify(lines,"abort",True,True,invalid="disk",disk="present")
    for missing in lines:
        verify([line for line in lines if line != missing],"abort",True,False,invalid="disk",disk="present")
    verify(lines + ["xnu: panic: XNUSMOKE synthetic abort after two tags"],"abort",True,False,invalid="disk",disk="present")
    verify(common_lines + return_lines, "abort", False, False)
    verify(common_lines + abort_lines, "return", False, False)
    print("PASS: actual shell validator rejects missing/wrong errno, unload, trace and world markers")
