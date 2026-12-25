#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Replay the isolated native diagnostic source patch on caller-supplied XNU.

No kernel build, VM, execution or real disk. The optional legacy input mode
reverses the pre-existing first thirteen patches on the four touched upstream
files in temporary storage before replaying the complete series.
"""
import argparse
import pathlib
import re
import shutil
import subprocess
import tempfile

X86 = pathlib.Path(__file__).resolve().parents[1]
BASE = ("config/MASTER", "bsd/conf/files", "bsd/vfs/vfs_conf.c", "bsd/kern/bsd_init.c")
NEW = tuple("bsd/miscfs/xnufatdiag/" + p for p in (
    "xnufatdiag.c", "fat16-readonly-parser.c", "fat16-readonly-parser.h"))
GUARD = "#if XNUFATDIAG && DEVELOPMENT && defined(__x86_64__)\n"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xnu", type=pathlib.Path, required=True)
    parser.add_argument("--legacy-first13-source", action="store_true")
    args = parser.parse_args()
    patches = sorted((X86 / "patches").glob("0*.patch"))
    diagnostic = X86 / "patches/0043-linux64-x86-xnufatdiag.patch"
    with tempfile.TemporaryDirectory(prefix="xnufatdiag-source-") as temp:
        work = pathlib.Path(temp)
        for path in BASE:
            dest = work / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.xnu / path, dest)
        def apply(patch, reverse=False):
            command = ["git", "apply", *("--include=" + p for p in (*BASE, *NEW))]
            if reverse:
                command.append("--reverse")
            subprocess.run([*command, str(patch)], cwd=work, check=True, timeout=10)
        if args.legacy_first13_source:
            for patch in reversed(patches[:13]):
                apply(patch, True)
        for patch in patches:
            if patch == diagnostic:
                break
            apply(patch)
        previous = {name:(work/name).read_text() for name in BASE}
        require(all(not (work/p).exists() for p in NEW), "native data files existed before diagnostic patch")
        apply(diagnostic)
        root = (work/BASE[3]).read_text()
        require(root.count(GUARD) == 2, "unexpected diagnostic BSD startup callsite count")
        stripped = re.sub(re.escape(GUARD) + r".*?^#endif\n", "", root, flags=re.M | re.S)
        # The two extra blank lines separate the gated startup block.
        stripped = stripped.replace("\n\n\n#if CONFIG_NETBOOT", "\n\n\n#if CONFIG_NETBOOT")
        require(stripped == previous[BASE[3]], "non-diagnostic BSD startup semantics changed")
        require(root.index("panic(\"rootvp not authenticated after mounting\");") < root.index("xnufatdiag_probe_root();") < root.index("devfs_kernel_mount(mounthere);"),
                "diagnostic did not follow native root policy and precede later startup")
        config = (work/BASE[0]).read_text()
        require(config.replace("options\t\tXNUFATDIAG\t# Bounded diagnostic FAT16 root\t# <xnufatdiag>\n", "") == previous[BASE[0]], "unrelated MASTER change")
        files = (work/BASE[1]).read_text()
        require(files.replace("bsd/miscfs/xnufatdiag/xnufatdiag.c\toptional xnufatdiag\n", "") == previous[BASE[1]], "unrelated files configuration change")
        conf = (work/BASE[2]).read_text()
        require(conf.count(GUARD) == 5, "diagnostic VFS registration not fully guarded")
        require(conf.index('.vfc_name = "xnufatdiag"') < conf.index('.vfc_name = "mockfs"'), "diagnostic root callback after MOCKFS")
        require('.vfc_flags = MNT_LOCAL | MNT_RDONLY | MNT_NOEXEC | MNT_NOSUID | MNT_NODEV,' in conf,
                "diagnostic mount flags not strictly read-only/no-exec")
        code = (work/NEW[0]).read_text()
        require(code.count(GUARD) == 1 and code.endswith("#endif /* XNUFATDIAG && DEVELOPMENT && __x86_64__ */\n"), "native TU not entirely guarded")
        for needle in (".vfs_init = fatdiag_init", "vnode_create(", "buf_meta_bread(", "VNOP_IOCTL(devvp, DKIOCISWRITABLE", "vnode_authorize(vp, NULLVP", "mac_vnode_check_stat(ctx, NOCRED, vp)", "vn_open_auth(&nd", "vn_rdwr(UIO_READ", "namei(&missing)", "vn_close(vp, mode", "xnufatdiag_probe_complete();"):
            require(needle in code, "missing native step " + needle)
        require("UIO_SYSSPACE, 0, vfs_context_ucred(ctx)" in code and "IO_NOAUTH," not in code and ".vfs_mount =" not in code,
                "native authorization changed or general-purpose VFS mount enabled")
        for name in NEW[1:]:
            require((work/name).read_bytes() == (X86/"tests"/pathlib.Path(name).name).read_bytes(),
                    "canonical parser mismatch " + name)
        apply(diagnostic, True)
        require(all((work/name).read_text() == previous[name] for name in BASE), "diagnostic patch not reversible on original files")
        require(all(not (work/p).exists() for p in NEW), "diagnostic patch reverse left source files")
    print("PASS: native diagnostic patch applies/reverses; ordinary BSD root lifecycle unchanged; guarded configuration, native APIs and exact parser verified")


if __name__ == "__main__":
    main()
