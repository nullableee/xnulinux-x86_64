#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile the actual 0018 topology helper and EFI guards in tiny native fixtures.

Model only the DT/boot argument inputs and the pre-existing native continuations:
no real EFI calls, kernel compilation, privileged page-table access or VM.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = Path(__file__).resolve().parents[2] / "patches/0018-linux64-x86-hosted-cpu-count-no-efi.patch"
added = "\n".join(line[1:] for line in patch.read_text().splitlines()
                  if line.startswith("+") and not line.startswith("+++"))
count = re.search(r"static uint32_t\nlinux64_hosted_cpu_count\(void\)\n\{.*?^\}", added, re.M | re.S)
if count is None:
    raise SystemExit("missing 0018 CPU-count helper")
guards = re.findall(r"^\tif \(linux64_hook\) \{\n.*?^\t\}", added, re.M | re.S)

def guard(marker):
    matches = [part for part in guards if marker in part]
    if len(matches) != 1:
        raise SystemExit("missing or ambiguous 0018 guard: " + marker)
    return matches[0]

prologue = r"""
#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int DTEntry;
#define kSuccess 0
#define FALSE 0
static unsigned long linux64_hook;
static unsigned int max_ncpus;
static struct { unsigned int max_cpus; } machine_info;
static unsigned int native_hits, lookups, reads;
static unsigned int no_platform, no_property, null_property, property_len;
static unsigned char data[8];
static jmp_buf panic_env;
static const char *expected_panic;

static int SecureDTLookupEntry(int root, const char *path, DTEntry *entry)
{
    assert(root == 0 && !strcmp(path, "/efi/platform"));
    lookups++;
    *entry = 7;
    return no_platform ? -1 : kSuccess;
}

static int SecureDTGetProperty(DTEntry entry, const char *name,
                               const void **value, unsigned int *size)
{
    assert(entry == 7 && !strcmp(name, "Linux64CPUCount"));
    reads++;
    *value = null_property ? NULL : data + 1; /* intentionally unaligned */
    *size = property_len;
    return no_property ? -1 : kSuccess;
}

static _Noreturn void panic(const char *msg)
{
    if (!expected_panic || strcmp(expected_panic, msg)) {
        fprintf(stderr, "Unexpected panic: %s\n", msg);
        abort();
    }
    longjmp(panic_env, 1);
}

typedef struct {
    uint32_t efiSystemTable;
    uint32_t efiRuntimeServicesPageStart;
    uint32_t efiRuntimeServicesPageCount;
    uint64_t efiRuntimeServicesVirtualPageStart;
} boot_args;
static boot_args ba;
static struct { void *bootArgs; } PE_state;
static void *gPEEFISystemTable, *gPEEFIRuntimeServices;
"""
# Stitch the exact added guards into minimal versions of their original
# surrounding functions. Native continuations have a single side-effect
# marker so the fixture can distinguish correct bypass from accidental entry.
driver = (
    "static uint32_t acpi_count_enabled_logical_processors(void) {\n"
    "\tuint32_t enabled_cpu_count = 0;\n"
    + guard("linux64_hosted_cpu_count") +
    "\n\tnative_hits++; return 6;\n}\n"
    "static void efi_init(void) {\n"
    "\tboot_args *args = (boot_args *)PE_state.bootArgs;\n"
    + guard("Unexpected EFI runtime metadata") +
    "\n\t(void)args; native_hits++;\n}\n"
    "static bool bootloader_valid_page(unsigned int ppn) {\n"
    + guard("no guest EFI runtime pages") +
    "\n\t(void)ppn; native_hits++; return true;\n}\n"
    "static void hibernate_newruntime_map(void) {\n"
    + guard("Linux64 hosted EFI runtime remap not supported") +
    "\n\tnative_hits++;\n}\n"
    "static uint64_t efi_get_cfgtbl_by_guid(void) {\n"
    + guard("return 0;") +
    "\n\tnative_hits++; return 0x12345000;\n}\n"
)
tests = r"""
#define MALFORMED "Missing or malformed Linux64CPUCount"
#define UNSUPPORTED "Unsupported Linux64CPUCount (only BSP world is implemented)"
#define META "Unexpected EFI runtime metadata in Linux64 hosted boot"
#define EXPECT_PANIC(expr, message) do { \
    unsigned int old_hits = native_hits; \
    expected_panic = (message); \
    if (setjmp(panic_env) == 0) { expr; abort(); } \
    expected_panic = NULL; \
    assert(native_hits == old_hits); \
} while (0)

static void write_count(uint32_t count)
{
    memcpy(data + 1, &count, sizeof(count));
}

static void reset(void)
{
    linux64_hook = 1;
    max_ncpus = machine_info.max_cpus = 64;
    native_hits = lookups = reads = 0;
    no_platform = no_property = null_property = 0;
    property_len = 4;
    write_count(1);
    memset(&ba, 0, sizeof(ba));
    PE_state.bootArgs = &ba;
    gPEEFISystemTable = gPEEFIRuntimeServices = &ba;
}

int main(void)
{
    reset();
    assert(acpi_count_enabled_logical_processors() == 1);
    assert(max_ncpus == 1 && machine_info.max_cpus == 1);
    assert(lookups == 1 && reads == 1 && native_hits == 0);

    reset();
    no_platform = 1;
    EXPECT_PANIC((void)acpi_count_enabled_logical_processors(), MALFORMED);
    assert(reads == 0);
    reset();
    no_property = 1;
    EXPECT_PANIC((void)acpi_count_enabled_logical_processors(), MALFORMED);
    reset();
    null_property = 1;
    EXPECT_PANIC((void)acpi_count_enabled_logical_processors(), MALFORMED);
    const unsigned int bad_lengths[] = {0, 1, 3, 5, 8};
    for (volatile unsigned int i = 0; i < sizeof(bad_lengths)/sizeof(bad_lengths[0]); ++i) {
        reset();
        property_len = bad_lengths[i];
        EXPECT_PANIC((void)acpi_count_enabled_logical_processors(), MALFORMED);
    }
    const uint32_t bad_counts[] = {0, 2, 64, UINT32_MAX};
    for (volatile unsigned int i = 0; i < sizeof(bad_counts)/sizeof(bad_counts[0]); ++i) {
        reset();
        write_count(bad_counts[i]);
        EXPECT_PANIC((void)acpi_count_enabled_logical_processors(), UNSUPPORTED);
        assert(max_ncpus == 64 && machine_info.max_cpus == 64);
    }

    /* Hosted absence is intentional: no service pointers or firmware access. */
    reset();
    efi_init();
    assert(!gPEEFISystemTable && !gPEEFIRuntimeServices && native_hits == 0);
    assert(efi_get_cfgtbl_by_guid() == 0);
    assert(!bootloader_valid_page(0));
    assert(!bootloader_valid_page(0x7ea1));
    assert(native_hits == 0);
    EXPECT_PANIC(hibernate_newruntime_map(), "Linux64 hosted EFI runtime remap not supported");

    /* Contradictory runtime metadata is not accepted or silently ignored. */
    reset();
    PE_state.bootArgs = NULL;
    EXPECT_PANIC(efi_init(), META);
    reset();
    ba.efiSystemTable = 0x1000;
    EXPECT_PANIC(efi_init(), META);
    reset();
    ba.efiRuntimeServicesPageStart = 1;
    EXPECT_PANIC(efi_init(), META);
    reset();
    ba.efiRuntimeServicesPageCount = 1;
    EXPECT_PANIC(efi_init(), META);
    reset();
    ba.efiRuntimeServicesVirtualPageStart = 0x1000;
    EXPECT_PANIC(efi_init(), META);

    /* A non-hosted invocation must retain its native continuation. */
    reset();
    linux64_hook = 0;
    no_platform = 1;
    assert(acpi_count_enabled_logical_processors() == 6);
    assert(lookups == 0 && reads == 0 && native_hits == 1);
    assert(max_ncpus == 64 && machine_info.max_cpus == 64);
    efi_init();
    assert(gPEEFISystemTable == &ba && gPEEFIRuntimeServices == &ba);
    assert(efi_get_cfgtbl_by_guid() == 0x12345000);
    assert(bootloader_valid_page(0));
    hibernate_newruntime_map();
    assert(native_hits == 5);
    puts("PASS: strict hosted DT topology, EFI absence/contradiction guards, unchanged native continuation");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnu-hosted-cpu-") as directory:
    src = Path(directory) / "fixture.c"
    exe = Path(directory) / "fixture"
    src.write_text(prologue + count.group() + "\n" + driver + tests)
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
