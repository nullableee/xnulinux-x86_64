// SPDX-License-Identifier: GPL-2.0-only
/* PID 1 for the *diskless smoke guest*. Never run module loads on the host. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

static void end_guest(int success)
{
    puts(success ? "XNUSMOKE:PASS" : "XNUSMOKE:FAIL");
    fflush(stdout);
    /* QEMU -no-reboot exits at guest reset even without ACPI poweroff. */
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}

static int load(const char *file, const char *args)
{
    int fd = open(file, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror(file); end_guest(0); }
    int err = syscall(SYS_finit_module, fd, args, 0) == 0 ? 0 : errno;
    close(fd);
    return err;
}

int main(void)
{
    if (getpid() != 1 || access("/xnulinux-smoke-initramfs", R_OK) != 0)
        return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("XNUSMOKE:INIT");
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0 ||
        mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
        perror("mount guest pseudofs");
        end_guest(0);
    }
    int err = load("/fki_x86.ko", "");
    if (err || access("/proc/fki_x86_live", R_OK) != 0) {
        printf("XNUSMOKE:FKI_INIT_FAILED errno=%d\n", err);
        end_guest(0);
    }
    puts("XNUSMOKE:FKI_READY");
    /* The current FKI queues its very first record through the actual
     * kernel ring. Observe the file written by the independent logger. */
    int trace_ok = 0;
    for (unsigned int attempt = 0; attempt < 30 && !trace_ok; ++attempt) {
        char buf[8192];
        int fd = open("/home/spotlight/xnu-boot.log", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t n = read(fd, buf, sizeof(buf)-1);
            close(fd);
            if (n > 0) {
                buf[n] = '\0';
                trace_ok = strstr(buf, "fki-x86: trace ring ready\n") != NULL;
            }
        }
        if (!trace_ok) usleep(100000);
    }
    if (trace_ok) puts("XNUSMOKE:TRACE_RING_READY");
    else puts("XNUSMOKE:TRACE_RING_MARKER_ABSENT");
    err = load("/xnu_x86.ko", "image=xnulinux-smoke-absent.kernel");
    if (err != ENOENT || access("/sys/module/xnu_x86", F_OK) == 0) {
        printf("XNUSMOKE:UNEXPECTED_LOADER_RESULT errno=%d\n", err);
        end_guest(0);
    }
    puts("XNUSMOKE:LOADER_ENOENT");
    if (access("/xnulinux-smoke-world-abort", R_OK) == 0 ||
        access("/xnulinux-smoke-world-return", R_OK) == 0) {
        puts("XNUSMOKE:WORLD_BEGIN");
        err = load("/xnu_x86.ko",
                   "image=xnulinux-smoke-world.kernel ram_mb=128 kprintf_probe=0");
        if (err || access("/sys/module/xnu_x86", F_OK) != 0) {
            printf("XNUSMOKE:WORLD_LOAD_FAILED errno=%d\n", err);
            end_guest(0);
        }
        /* Logger is asynchronous. Require both completed tags and relay
         * evidence to serial; no guest disk or shared filesystem. */
        static char trace[64*1024];
        int ready = 0;
        for (unsigned int attempt = 0; attempt < 50 && !ready; ++attempt) {
            int fd = open("/home/spotlight/xnu-boot.log", O_RDONLY | O_CLOEXEC);
            ssize_t n = fd >= 0 ? read(fd, trace, sizeof(trace)-1) : -1;
            if (fd >= 0) close(fd);
            if (n > 0) {
                trace[n] = '\0';
                ready = strstr(trace, "site tag done a1=0x585301\n") &&
                        strstr(trace, "site tag done a1=0x585302\n");
            }
            if (!ready) usleep(100000);
        }
        puts("XNUSMOKE:WORLD_TRACE_BEGIN");
        puts(trace);
        puts("XNUSMOKE:WORLD_TRACE_END");
        if (!ready) end_guest(0);
        puts("XNUSMOKE:WORLD_COMPLETE");
    }
    end_guest(1);
    return 0;
}
