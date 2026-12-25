# Native HFS+: feasibility audit (2026-12-25)

Цель текущего этапа — проверить настоящий открытый HFS VFS-код на
точном XNU `12377.121.6` для изолированного тестового тома, без
исполнения userland и без ослабления политики доверия. Это не готовый
драйвер, не монтирование macOS и не APFS.

## Источник и provenance

[Официальный манифест macOS 26.5](https://github.com/apple-oss-distributions/distribution-macOS/blob/macos-265/release.json)
указывает `hfs-715.120.4`. Проверен официальный репозиторий
[apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs):

| Поле | Результат |
| --- | --- |
| Annotated tag object | `fa6f37df5ceb82c4149fa5caff89f75662457fc9` |
| Peeled commit | `124b970fd5390f1c2cd6f985478616a04f6eeb1f` |
| Архив source tar.gz (commit URL) | 1 805 274 байта |
| SHA-256 архива | `14e19317580587c748db674e339dcab5a583aeb616a410fe25dbea2f3392c9da` |

Проверены пути и типы всех 416 элементов архива (только файлы и
каталоги, 7 753 938 байт содержимого), затем исходники распакованы в
приватный каталог сборки. Архив и бинарные результаты в git не включены.
Лицензионные условия исходного проекта сохраняются; этот тест не
означает разрешения создавать или распространять нелицензированные
копии macOS.

## Build/KPI audit

В XNU нет встроенного HFS-драйвера: `bsd/vfs/vfs_conf.c` не содержит
регистрацию HFS. [Upstream README](https://raw.githubusercontent.com/apple-oss-distributions/hfs/hfs-715.120.4/README)
предусматривает сборку HFS.kext и HFSEncodings.kext с настоящими
экспортированными XNU-заголовками. Xcode project содержит 39 единиц
компиляции для HFS.kext и 3 — для HFSEncodings. Исходная конфигурация
macOS (`core/kext-config.h`) сохраняет FIFO, quota, named streams,
directory links, searchfs и compression; lock/layout и feature flags
не заменялись самодельными определениями.

[Метаданные HFS.kext](https://raw.githubusercontent.com/apple-oss-distributions/hfs/hfs-715.120.4/core/macosx-Info.plist)
указывают KPI BSD, IOKit, libkern, Mach, private и unsupported, а также
HFSEncodings. [Native IOKit entry](https://raw.githubusercontent.com/apple-oss-distributions/hfs/hfs-715.120.4/core/hfs_iokit.cpp)
в ходе штатного `IOService::start` регистрирует VFS через `vfs_fsadd`,
инициализирует зоны и sysctl; драйвер соответствует ресурсу `IOBSD`.
В [`hfs_vfsops.c`](https://raw.githubusercontent.com/apple-oss-distributions/hfs/hfs-715.120.4/core/hfs_vfsops.c)
путь монтирования использует действительный OSKext load tag и retain;
просто вызвать функцию mount или подставить фиктивный kext identity
недостаточно. Реальные регистрация, ABI, зависимости, доверенная
загрузка и жизненный цикл остаются отдельными задачами.

Из 99 уникальных системных `#include` всех условных ветвей core и
encodings 96 найдены в XNU `EXPORT_HDRS` либо имеющемся SDK.
`stdbool.h` предоставляется самим Clang, `crypto/aes.h` находится
в условной ветви `CONFIG_PROTECT`. Для полного неизменённого HFS kext
обнаружен реальный недостающий заголовок:
`AppleKeyStore/AppleKeyStoreFSServices.h` — из `core/hfs_iokit.h`,
включается безусловно. Локальный XNU `AppleKeyStoreInterface.h` является
другим интерфейсом. Никакой замены API, заглушки или обхода key services
нет. Полная компиляция/линковка не доказана.

## Compile-only результаты

Clang 24.0.0git (`58c46bae21181fb4240cf964461bea738d96d50e`),
цель `x86_64-apple-macos26.5`; точные XNU `12377.121.6` `EXPORT_HDRS`
и существующий ravynOS SDK 10.15 для fallback-заголовков. Это не
официальный SDK Tahoe.

- Сырые EXPORT_HDRS в режиме `-DKERNEL`: `core/hfs_endian.c` и
  `core/UnicodeWrappers.c` завершились с кодом 1: неполные типы
  `lck_mtx_t`, `lck_rw_t`, `lck_spin_t`, `struct quotafile` и отсутствующий
  `zone_t`. Объекты не были созданы.
- В upstream XNU `makedefs/MakeInc.def` правило `KPINCFRAME_UNIFDEF`
  экспортирует приватные Kernel.framework headers с `KERNEL_PRIVATE`,
  `KERNEL` и `PRIVATE`, без внутреннего `XNU_KERNEL_PRIVATE`. Для
  единственного повторного compile-only теста сырого экспортированного
  дерева использованы эти штатные селекторы (`-DKERNEL_PRIVATE -DPRIVATE`),
  без изменения исходников или определения типов вручную.
- `core/hfs_endian.c`: PASS, exit 0, пустой compile log; Mach-O x86_64
  `MH_OBJECT` 12 312 байт, SHA-256
  `45aab4f05a722efe153d39b2eeeca31605683b6c651ef9b397b778c4dfd05e9c`.
  `LC_BUILD_VERSION`: macOS 26.5 minimum, SDK 10.15. Определены реальные
  `hfs_swap_BTNode`, `hfs_swap_HFSPlusBTInternalNode`,
  `hfs_swap_HFSPlusForkData`. Остались ожидаемые ссылки на
  `hfs_mark_inconsistent`, `panic`, `printf`, `vfs_fsprivate`,
  `vfs_statfs`, `vnode_fsnode`, `vnode_mount`. Никакой линковки, загрузки
  или исполнения не было. Повторный private-export тест UnicodeWrappers
  не выполнялся.

Воспроизведение успешной проверочной единицы компиляции (подставить
собственные пути к проверенному source checkout, Clang, сгенерированным
заголовкам и SDK; `$OUT` — существующий приватный каталог):

```bash
CLANG24=/path/to/xnu-clang/bin/clang-24
HFS_SRC=/path/to/hfs-124b970fd5390f1c2cd6f985478616a04f6eeb1f
XNU_EXPORT=/path/to/XNU/obj/EXPORT_HDRS
SDK=/path/to/ravynOS.sdk
OUT=/path/to/private-output
KF="$SDK/System/Library/Frameworks/Kernel.framework"

(ulimit -v 1572864; timeout --signal=TERM --kill-after=3s 30s \
 nice -n15 ionice -c3 "$CLANG24" \
 --target=x86_64-apple-macos26.5 -mkernel -std=gnu99 \
 -DKERNEL -DKERNEL_PRIVATE -DPRIVATE -ffreestanding -fno-common \
 -fvisibility=hidden -O2 -Werror=implicit-function-declaration \
 -Werror=incompatible-pointer-types -Wno-unused-parameter \
 -Wno-shorten-64-to-32 -Wformat-nonliteral -isysroot "$SDK" \
 -I "$HFS_SRC/core" -I "$HFS_SRC/hfs_encodings" \
 -I "$XNU_EXPORT/bsd" -I "$XNU_EXPORT/osfmk" \
 -I "$XNU_EXPORT/libkern" -I "$XNU_EXPORT/iokit" \
 -I "$XNU_EXPORT/pexpert" -I "$XNU_EXPORT/libsa" \
 -I "$XNU_EXPORT/config" -I "$XNU_EXPORT/security" -I "$XNU_EXPORT/san" \
 -isystem "$KF/PrivateHeaders" -isystem "$KF/Headers" \
 -include "$HFS_SRC/core/kext-config.h" \
 -c "$HFS_SRC/core/hfs_endian.c" -o "$OUT/hfs_endian.o")
llvm-readobj --file-headers --macho-version-min "$OUT/hfs_endian.o"
llvm-nm --undefined-only "$OUT/hfs_endian.o"
```

Это проверка одной настоящей единицы исходного HFS-кода, а не kext,
совместимость ABI или mount. Перед тестами соблюдались условия
MemAvailable ≥ 4 GiB, memory PSI full avg10=0 и ≥ 8 GiB свободного
места; каждый compile ограничен 30 секундами и низким приоритетом.

## Read-only VFS semantics and isolated next stage

Исторический патч `0003` добавил особое writable root для hosted HFS,
но `0031` уже полностью вернул upstream `MNT_RDONLY | MNT_ROOTFS`.
`x86_64/tests/test-root-mount-readonly.py` повторил все 42 патча на
временной копии `bsd/vfs/vfs_subr.c` и подтвердил, что итоговый файл
побайтно совпадает с чистым XNU. Native MOCKFS сохраняет флаги `0x5001`
(RO, ROOTFS и LOCAL). Новый runtime этого теста не запускался.

Текущий native storage transport доказал чтение оригинального
изолированного md0, а не файловую систему. После настоящей сборки и
штатной регистрации HFS следующий независимый тест — небольшой
чистый, нежурналируемый и незашифрованный HFS+ том, предоставленный
как отдельный immutable block device (а не весь GPT и не пользовательский
диск), с собственным неисполняемым текстовым файлом. Stock HFS использует
native `VNOP_IOCTL` для blocksize/count; для неподдерживаемого physical
blocksize предусмотрен штатный fallback. До запуска PID 1 требуется
проверить настоящий mount RO, root vnode, lookup/read исходного текста
и отсутствие записей, затем остановить изолированную VM. Не считать
этот тест APFS, startup настоящего macOS root или разрешением exec.
