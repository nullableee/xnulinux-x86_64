// SPDX-License-Identifier: GPL-2.0-only
/* PID 1 for the *diskless smoke guest*. Never run module loads on the host. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/mount.h>
#ifdef SMOKE_SYSCALL_MSRS
#include <stdint.h>
#include <linux/major.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#endif
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

/* Unknown sysfs errors are not evidence of an unloaded module. */
static int xnu_module_present(void)
{
    if (access("/sys/module/xnu_x86", F_OK) == 0) return 1;
    return errno == ENOENT ? 0 : -1;
}

static int world_load_matches(int abort_expected, int error, int present)
{
    return abort_expected ? error == ECANCELED && present == 0 :
                            error == 0 && present == 1;
}

/* Keep the guest's FKI logger and userspace observer runnable on CPU1
 * while CPU0 runs synchronous XNU code, potentially with IRQs masked. */
static int pin_cpu(unsigned int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

static void relay_trace(int readyfd)
{
    if (pin_cpu(1) < 0) _exit(2);
    int fd = open("/home/spotlight/xnu-boot.log", O_RDONLY | O_CLOEXEC);
    if (fd < 0) _exit(2);
    puts("XNUSMOKE:REAL_OBSERVER_READY");
    if (write(readyfd, "!", 1) != 1) _exit(2);
    close(readyfd);
    char prev[384] = "";
    size_t total = 0;
    for (unsigned int tick = 0; ; ++tick) {
        char buf[4096];
        /* Cap serial traffic even in an error loop; always observe live state. */
        for (int batch = 0; batch < 4 && total < 2*1024*1024; ++batch) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            total += (size_t)n;
            if (fwrite(buf, 1, (size_t)n, stdout) != (size_t)n) _exit(2);
            if (total >= 2*1024*1024) puts("\nXNUSMOKE:REAL_FILE_RELAY_CAPPED");
        }
        int live = open("/proc/fki_x86_live", O_RDONLY | O_CLOEXEC);
        if (live >= 0) {
            ssize_t n = read(live, buf, sizeof(prev)-1);
            close(live);
            if (n > 0) {
                buf[n] = 0;
                if (strcmp(prev, buf) || tick % 40 == 0) {
                    printf("XNUSMOKE:REAL_LIVE %s", buf);
                    memcpy(prev, buf, (size_t)n+1);
                }
            }
        }
        usleep(50000);
    }
}

static void run_real(void)
{
    int syncfd[2];
    if (pipe(syncfd) < 0) { perror("guest pipe"); end_guest(0); }
    pid_t pid = fork();
    if (pid < 0) { perror("guest fork"); end_guest(0); }
    if (!pid) {
        close(syncfd[0]);
        relay_trace(syncfd[1]);
        _exit(2);
    }
    close(syncfd[1]);
    char ready;
    if (read(syncfd[0], &ready, 1) != 1 || ready != '!') {
        puts("XNUSMOKE:REAL_OBSERVER_FAILED"); end_guest(0);
    }
    close(syncfd[0]);
    puts("XNUSMOKE:REAL_BEGIN");
    /* The isolated QEMU guest has a legacy UART; do not make this boot
     * line probe unmapped platform-specific MMIO UART registers. Linux
     * next_arg() recognizes and removes double quotes around the value. */
    int smoke_disk = access("/xnulinux-smoke-ramdisk", R_OK) == 0;
    int smoke_exec = access("/xnulinux-smoke-exec-ramdisk", R_OK) == 0;
    int smoke_storage = access("/xnulinux-smoke-storage-transport", R_OK) == 0;
    int smoke_fat_diag = access("/xnulinux-smoke-fat-diag", R_OK) == 0;
    int smoke_macho_diag = access("/xnulinux-smoke-macho-diag", R_OK) == 0;
    int smoke_dt_memory_map = access("/xnulinux-smoke-dt-memory-map", R_OK) == 0;
    if (smoke_dt_memory_map && !smoke_macho_diag) end_guest(0);
    if (smoke_disk + smoke_exec + smoke_storage + smoke_fat_diag + smoke_macho_diag > 1) end_guest(0);
    if (smoke_disk) puts("XNUSMOKE:REAL_DISK_FIXTURE_BEGIN");
    if (smoke_exec) puts("XNUSMOKE:REAL_EXEC_FIXTURE_BEGIN");
    if (smoke_storage) puts("XNUSMOKE:REAL_STORAGE_FIXTURE_BEGIN");
    if (smoke_fat_diag) puts("XNUSMOKE:REAL_FAT_DIAG_BEGIN");
    if (smoke_macho_diag) puts("XNUSMOKE:REAL_MACHO_DIAG_BEGIN");
    if (smoke_dt_memory_map) puts("XNUSMOKE:REAL_DT_MEMORY_MAP_BEGIN");
    int err = load("/xnu_x86.ko", smoke_dt_memory_map ?
                   "image=xnulinux-hosted-machodiag.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_macho_diag=1 smoke_dt_memory_map=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-macho-diag\"" : smoke_macho_diag ?
                   "image=xnulinux-hosted-machodiag.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_macho_diag=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-macho-diag\"" : smoke_fat_diag ?
                   "image=xnulinux-hosted-fatdiag.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_fat_diag=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag\"" : smoke_storage ?
                   "image=xnulinux-hosted-real.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_storage_transport=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-storage-transport\"" : smoke_exec ?
                   "image=xnulinux-hosted-real.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_exec_ramdisk=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-exec\"" : smoke_disk ?
                   "image=xnulinux-hosted-real.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 smoke_ramdisk=1 "
                   "boot_line=\"-v mmio_uart=0 rd=md0 linux64-smoke-ramdisk\"" :
                   "image=xnulinux-hosted-real.kernel ram_mb=128 nr_cpus=1 conservative_boot=1 "
                   "kprintf_probe=0 allow_unhosted=0 boot_line=\"-v mmio_uart=0\"");
    printf("XNUSMOKE:REAL_LOAD_RETURN errno=%d\n", err);
    /* Let asynchronous logger/observer flush the last records before reset. */
    usleep(600000);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    puts("XNUSMOKE:REAL_OBSERVER_END");
    /* Successful finit_module alone doesn't prove even one instruction in
     * vstart executed. Never emit the synthetic-test PASS for a real kernel. */
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}

#ifdef SMOKE_SYSCALL_MSRS
/* Linux's MSR device is opened read-only inside the disposable VM. */
static int snapshot_syscall_msrs(int fd, uint64_t values[7])
{
    static const off_t msrs[] = {
        0xc0000081, 0xc0000082, 0xc0000083, 0xc0000084, 0x174, 0x175, 0x176,
    };
    for (size_t i = 0; i < sizeof(msrs) / sizeof(*msrs); ++i) {
        if (pread(fd, &values[i], sizeof(values[i]), msrs[i]) != sizeof(values[i]))
            return -1;
    }
    return 0;
}
#endif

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
    int real = access("/xnulinux-smoke-real", R_OK) == 0;
    if (!real && (access("/xnulinux-smoke-storage-transport", R_OK) == 0 ||
                  access("/xnulinux-smoke-fat-diag", R_OK) == 0 ||
                  access("/xnulinux-smoke-macho-diag", R_OK) == 0 ||
                  access("/xnulinux-smoke-dt-memory-map", R_OK) == 0)) end_guest(0);
    if (real && pin_cpu(0) < 0) { perror("pin guest loader"); end_guest(0); }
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
    if (real) run_real();
    int abort_expected = access("/xnulinux-smoke-world-abort", R_OK) == 0;
    int return_expected = access("/xnulinux-smoke-world-return", R_OK) == 0;
    if (abort_expected || return_expected) {
        if (abort_expected && return_expected) end_guest(0);
        int private_stack = access("/xnulinux-smoke-world-private-stack", R_OK) == 0;
        int rng_invalid = access("/xnulinux-smoke-world-rng-invalid", R_OK) == 0;
        int clock_invalid = access("/xnulinux-smoke-world-clock-invalid", R_OK) == 0;
        int aes_invalid = access("/xnulinux-smoke-world-aes-invalid", R_OK) == 0;
        int disk_invalid = access("/xnulinux-smoke-world-disk-invalid", R_OK) == 0;
        int disk_test = access("/xnulinux-smoke-world-disk-test", R_OK) == 0;
        int disk_present = access("/xnulinux-smoke-ramdisk", R_OK) == 0;
        int invalid_count = rng_invalid + clock_invalid + aes_invalid + disk_invalid;
        if (invalid_count > 1 ||
            (invalid_count && (!abort_expected || !private_stack)) ||
            (disk_present && !disk_test) || (disk_test && !private_stack) ||
            (disk_invalid && (!disk_test || !disk_present))) end_guest(0);
        puts("XNUSMOKE:WORLD_BEGIN");
        if (private_stack) puts("XNUSMOKE:PRIVATE_STACK_BEGIN");
        if (disk_test) puts("XNUSMOKE:DISK_TEST_BEGIN");
#ifdef SMOKE_SYSCALL_MSRS
        const char *msr_path = "/dev/xnulinux-smoke-msr0";
        if (!return_expected || !private_stack || pin_cpu(0) ||
            mknod(msr_path, S_IFCHR | 0600, makedev(MSR_MAJOR, 0))) {
            perror("prepare guest Linux MSR device");
            end_guest(0);
        }
        int msr_fd = open(msr_path, O_RDONLY | O_CLOEXEC);
        uint64_t msr_before[7], msr_after[7];
        if (msr_fd < 0 || snapshot_syscall_msrs(msr_fd, msr_before)) {
            perror("read guest Linux MSRs before switching");
            end_guest(0);
        }
#endif
        err = load("/xnu_x86.ko", disk_present ?
                   "image=xnulinux-smoke-world.kernel ram_mb=128 kprintf_probe=0 smoke_ramdisk=1" :
                   "image=xnulinux-smoke-world.kernel ram_mb=128 kprintf_probe=0");
        printf("XNUSMOKE:WORLD_LOAD_RETURN errno=%d\n", err);
        int present = xnu_module_present();
        if (!world_load_matches(abort_expected, err, present)) {
            printf("XNUSMOKE:WORLD_LOAD_FAILED errno=%d present=%d\n", err, present);
            end_guest(0);
        }
#ifdef SMOKE_SYSCALL_MSRS
        if (snapshot_syscall_msrs(msr_fd, msr_after) ||
            memcmp(msr_before, msr_after, sizeof(msr_before)) || close(msr_fd)) {
            puts("XNUSMOKE:LINUX_MSR_RESTORE_FAILED");
            end_guest(0);
        }
        puts("XNUSMOKE:LINUX_MSR_RESTORED");
#endif
        puts(abort_expected ? "XNUSMOKE:WORLD_ABORT_ECANCELED" :
                             "XNUSMOKE:WORLD_RETURN_OK");
        /* Logger is asynchronous. Require completed world/cooperative
         * tags and the reconstructed scalar line; relay evidence. */
        static char trace[64*1024];
        int ready = 0;
        for (unsigned int attempt = 0; attempt < 50 && !ready; ++attempt) {
            int fd = open("/home/spotlight/xnu-boot.log", O_RDONLY | O_CLOEXEC);
            ssize_t n = fd >= 0 ? read(fd, trace, sizeof(trace)-1) : -1;
            if (fd >= 0) close(fd);
            if (n > 0) {
                trace[n] = '\0';
                ready = strstr(trace, "site tag done a1=0x585301\n") &&
                        strstr(trace, "site tag done a1=0x585302\n") &&
                        strstr(trace, "site tag done a1=0x585304\n") &&
                        strstr(trace, "site tag done a1=0x585305\n") &&
                        strstr(trace, "site tag done a1=0x585308\n") &&
                        strstr(trace, "site tag done a1=0x58530a\n") &&
                        strstr(trace, "\nxnu log: XNUSMOKE LOG OK\n");
                if (private_stack)
                    ready = ready && strstr(trace, "site tag done a1=0x585300\n") &&
                            strstr(trace, "site tag done a1=0x585303\n");
#ifdef SMOKE_SYSCALL_MSRS
                ready = ready && strstr(trace, "site tag done a1=0x58530c\n");
#endif
                if (disk_test)
                    ready = ready && strstr(trace, "site tag done a1=0x58530b\n");
                if (invalid_count)
                    ready = ready && strstr(trace, "site tag done a1=0x585309\n") &&
                            strstr(trace, rng_invalid ? "xnu: bounded RANDOM rejected (-22)\n" :
                                          clock_invalid ? "xnu: bounded WALLCLOCK rejected (-22)\n" :
                                          aes_invalid ? "xnu: bounded AES rejected (-22)\n" :
                                                        "xnu: bounded RAMDISK rejected (-22)\n");
            }
            if (!ready) usleep(100000);
        }
        puts("XNUSMOKE:WORLD_TRACE_BEGIN");
        puts(trace);
        puts("XNUSMOKE:WORLD_TRACE_END");
        if (!ready) end_guest(0);
        /* Failed module init automatically unwinds in Linux. A true
         * normal return leaves the module loaded: explicitly remove it,
         * without force, to exercise teardown too. */
        if (return_expected &&
            syscall(SYS_delete_module, "xnu_x86", O_NONBLOCK) != 0) {
            printf("XNUSMOKE:WORLD_UNLOAD_FAILED errno=%d\n", errno);
            end_guest(0);
        }
        if (xnu_module_present() != 0) {
            puts("XNUSMOKE:WORLD_UNLOAD_FAILED module not absent");
            end_guest(0);
        }
        puts("XNUSMOKE:WORLD_UNLOADED");
        puts("XNUSMOKE:WORLD_COMPLETE");
    }
    end_guest(1);
    return 0;
}
