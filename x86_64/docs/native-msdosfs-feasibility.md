# Native FAT (msdosfs): source and mount-ABI audit (2026-12-25)

Цель — проверить, есть ли настоящий открытый локальный VFS-драйвер
для независимого тестового тома, не выполняя macOS userland и не
меняя политику авторизации.

## Source pin

[Официальный манифест macOS 26.5](https://github.com/apple-oss-distributions/distribution-macOS/blob/macos-265/release.json)
указывает `msdosfs-788.100.31` (не более ранний `788.0.6.0.1`). Проверен
[официальный исходный репозиторий](https://github.com/apple-oss-distributions/msdosfs):

| Поле | Результат |
| --- | --- |
| Annotated tag object | `9bc42ed406ce22232706a5beaa95daf0519276a2` |
| Peeled commit | `8aac438d87dc696cf424f0c0f46e874e7d85b9f0` |
| Размер source tar.gz (commit URL) | 343 165 байт |
| SHA-256 архива | `e088e99f225599c99685fdd2f51d54ce0467461771c7a49cc1e7d48791f20b4f` |

Проверены пути и типы всех 117 записей архива (только обычные файлы
и каталоги, 1 589 764 байта содержимого). Исходники распакованы в
приватный каталог сборки. Не было установки, исполнения, загрузки
kext или переноса архива в git.

## Native kernel driver

Native kext состоит из шести C-файлов в
`msdosfs.kextproj/msdosfs.kmodproj`: `msdosfs_conv.c`,
`msdosfs_denode.c`, `msdosfs_fat.c`, `msdosfs_lookup.c`,
`msdosfs_vfsops.c`, `msdosfs_vnops.c`. Не следует смешивать их с
пользовательской FSKit-реализацией в `msdos_appex`.
В Xcode project для x86_64 предусмотрен `-mkernel`, а
`MODULE_START`/`MODULE_STOP` — `msdosfs_module_start`/`msdosfs_module_stop`.
[Info-msdosfs_kext.plist](https://raw.githubusercontent.com/apple-oss-distributions/msdosfs/msdosfs-788.100.31/Info-msdosfs_kext.plist)
указывает KPI BSD, libkern, Mach, unsupported, private и IOKit.
Прямые include native C-файлов и локальных заголовков найдены в
имеющихся настоящих экспортированных XNU-заголовках и SDK fallback.
Само наличие заголовков не подтверждает разрешение всех символов при линковке; отдельно выполнена compile-only проверка ниже.

В [msdosfs_vfsops.c](https://raw.githubusercontent.com/apple-oss-distributions/msdosfs/msdosfs-788.100.31/msdosfs.kextproj/msdosfs.kmodproj/msdosfs_vfsops.c)
штатный `msdosfs_module_start` регистрирует `msdos` через `vfs_fsadd` с
двумя векторами vnode operations; `msdosfs_module_stop` использует
`vfs_fsremove` и освобождает ресурсы. На macOS штатный
`MSDOSFS_AUTO_UNLOAD` включён: mount/unmount выполняют retain/release
реального OSKext load tag, поэтому обычная компиляция не создаёт
зарегистрированный или авторизованный kext. Не следует подменять
load tag, отключать этот жизненный цикл или использовать чужую
идентичность подписи.

## Compile-only результат всех шести native C TU

Локальные исходники native kmod и заголовки сверены байт-в-байт с
проверенным архивом, в том числе SHA-256 исходного
`msdosfs_conv.c`:
`b1872f8ace7983f0f593801d9d406e06da9308f373606c2a8dcc8af0e3a432fb`.
Никакого изменения исходников, подстановки типов или отключения
функциональных ветвей не выполнялось.

Использованы Clang 24.0.0git (commit
`58c46bae21181fb4240cf964461bea738d96d50e`), target
`x86_64-apple-macos26.5`, реальные `EXPORT_HDRS` XNU 12377.121.6
и ravynOS SDK 10.15 для fallback. Это **не** официальный внутренний
SDK macOS 26.5. Применён тот же документированный режим приватного
экспорта XNU (`KPINCFRAME_UNIFDEF` в upstream
`makedefs/MakeInc.def`): `KERNEL`, `KERNEL_PRIVATE`, `PRIVATE`,
без `XNU_KERNEL_PRIVATE` и без придуманных определений структур.
Native target использует предусмотренный исходным проектом
`-mkernel`.

- Первый проход: 5 из 6 TU успешно скомпилированы; у
  `msdosfs_vfsops.c` пять ошибок `use of undeclared identifier 'DEBUG'`
  (строки 1810, 1836, 1841, 1848, 1853). Это не отсутствующий
  файловый API: в штатной hibernation-ветви `DEBUG` используется
  при условном выводе диагностических сообщений.
- В оригинальном PBXProject Debug и Release конфигурации содержат
  `GCC_PREPROCESSOR_DEFINITIONS_NOT_USED_IN_PRECOMPS=DEBUG=1` и
  `DEBUG=0` соответственно. С официальным `DEBUG=1` отдельно
  успешно собран `msdosfs_vfsops.c` (19 720 байт,
  SHA-256 `c0df3c376c3d76d27d37d3ddbe5c33d67d29524b53cbeb9f542b638198729e4d`):
  Debug-диагностика тоже компилируется.
- Повторены **все шесть** единиц последовательно и согласованно
  с оригинальным Release-селектором `DEBUG=0`; все завершились
  exit 0. Получены Mach-O x86_64 `MH_OBJECT`, LC_BUILD_VERSION
  target macOS 26.5, SDK 10.15. В `msdosfs_fat.c` три штатных
  предупреждения о deprecated `min`; у остальных compile-лог пуст.

| TU | Байт | SHA-256 | Определённые / undefined symbols |
| --- | ---: | --- | ---: |
| msdosfs_conv | 10 224 | `9f20c70e5e408bb12874b8c808ef00e329da48e5284b549ac706d52378a06482` | 19 / 0 |
| msdosfs_denode | 8 568 | `1806de2b758589f68d31eda25f9f87f264dd9b7c2dd27c320aff72aa18e92a02` | 19 / 47 |
| msdosfs_fat | 19 008 | `65ad4004e86da5fe50325e003954ee8ce5f65a905b26deddc65b46f73c4957ea` | 39 / 60 |
| msdosfs_lookup | 11 144 | `4ea82737792e2ae9d819775879941ba513ec8a1c1cae1e52b7b386819272df6b` | 13 / 39 |
| msdosfs_vfsops | 18 576 | `62cfc2f119098e2a98b43da89491fd7cb4b39bd11564dc37a2f11bc7100dbfc7` | 31 / 93 |
| msdosfs_vnops | 28 000 | `44c6ee3d24e1c5f0cac687989f9443da07f457be80c428a5573efe6d5379ba57` | 43 / 126 |

В объектах подтверждены настоящие символы
`msdosfs_unix2dostime`, `msdosfs_dos2unixtime`,
`msdosfs_unicode_to_dos_name`, `msdosfs_deget`,
`msdosfs_fatentry`, `msdosfs_lookup_name`, `msdosfs_init`,
`msdosfs_mount`, `msdosfs_module_start`, `msdosfs_module_stop`.
В VFS TU остаются неразрешённые внешние ссылки, включая
`OSKextGetCurrentLoadTag`, `OSKextRetainKextWithLoadTag`,
`OSKextReleaseKextWithLoadTag`, `VNOP_IOCTL` и другие. Количество
символов — вывод llvm-nm для отдельных объектов, не подтверждение
KPI-совместимости или линковки.

Воспроизведение ограниченной compile-only проверки (подставить
свои пути к проверенному source checkout, Clang, сгенерированным
заголовкам и SDK; `OUT` — приватный каталог новых объектов):

```bash
CLANG24=/path/to/xnu-clang/bin/clang-24
FAT_SRC=/path/to/official/msdosfs-8aac438d87dc696cf424f0c0f46e874e7d85b9f0/msdosfs.kextproj/msdosfs.kmodproj
XNU_EXPORT=/path/to/XNU/obj/EXPORT_HDRS
SDK=/path/to/ravynOS.sdk
OUT=/path/to/private-output
KF="$SDK/System/Library/Frameworks/Kernel.framework"

for name in msdosfs_conv msdosfs_denode msdosfs_fat msdosfs_lookup msdosfs_vfsops msdosfs_vnops; do
  (ulimit -v 1572864; timeout --signal=TERM --kill-after=3s 30s \
    nice -n15 ionice -c3 "$CLANG24" \
    --target=x86_64-apple-macos26.5 -mkernel -std=gnu99 \
    -DKERNEL -DKERNEL_PRIVATE -DPRIVATE -DDEBUG=0 -ffreestanding -fno-common \
    -fvisibility=hidden -O2 -Werror=implicit-function-declaration \
    -Werror=incompatible-pointer-types -Wno-unused-parameter \
    -Wno-shorten-64-to-32 -Wformat-nonliteral -isysroot "$SDK" \
    -I "$FAT_SRC" -I "$XNU_EXPORT/bsd" -I "$XNU_EXPORT/osfmk" \
    -I "$XNU_EXPORT/libkern" -I "$XNU_EXPORT/iokit" \
    -I "$XNU_EXPORT/pexpert" -I "$XNU_EXPORT/libsa" \
    -I "$XNU_EXPORT/config" -I "$XNU_EXPORT/security" -I "$XNU_EXPORT/san" \
    -isystem "$KF/PrivateHeaders" -isystem "$KF/Headers" \
    -c "$FAT_SRC/$name.c" -o "$OUT/$name.o") || exit
  llvm-readobj --file-headers --macho-version-min "$OUT/$name.o"
  llvm-nm --undefined-only "$OUT/$name.o"
done
```

Перед каждым compile соблюдены условия MemAvailable ≥ 4 GiB,
memory PSI full avg10=0, ≥ 8 GiB свободного места и отсутствие
параллельной VM/компиляции. Сохранены только новые приватные
артефакты и контрольные суммы вне git.

Это полноценное подтверждение **компиляции шести отдельных
неизменённых единиц исходного кода**, но не результат full
Xcode build или линковки kext. Не доказаны ABI, разрешение
настоящих KPI, совместимый авторизованный OSKext lifecycle,
инициализация VFS или монтирование. Ни kext, ни отдельные
объекты не загружались и не выполнялись.

## Stock mount ABI: вторичный том, не root

В исходнике `msdosfs_module_start` флаги `vfs_fsadd` **не включают**
`VFS_TBLCANMOUNTROOT`. Декларация `msdosfs_mountroot` существует в
`msdosfsmount.h`, но реализации и регистрации этого entry point нет.
`msdosfs_vfs_mount` безусловно получает `msdosfs_args` через `copyin`
с пользовательского адреса. Настоящий штатный mount требует подходящего
VFS-контекста, доступного блочного vnode, действительных аргументов
и авторизованного mount-вызова. FAT не сохраняет native Unix ownership;
штатный mount добавляет `MNT_IGNORE_OWNERSHIP`.

Точная версия XNU `12377.121.6`:

- `bsd/vfs/vfs_subr.c:vfs_mountroot` пробует только зарегистрированные
  root-capable реализации или `vfc_mountroot` callback. Для FAT это
  условие не выполнено.
- `bsd/vfs/kpi_vfs.c:vfs_fsadd` превращает `VFS_TBLLOCALVOL` без
  generic-mount-args в `VFC_VFSLOCALARGS`.
- `bsd/vfs/vfs_syscalls.c:mount_common` отвергает обыкновенный
  `kernel_mount` для local args; специальные system-role/BaseSystem
  пути не являются штатным FAT mount ABI. `vfs_mount_at_path` разрешает
  только `lifs` и `nfs`.

Следовательно, FAT-драйвер не является stock root-mount решением для
этапа до Ring 3, и его нельзя выдавать за таковое. Не добавлять root flag,
не применять исключения для системного монтирования, не подменять
user pointers или авторизацию. После легитимной инициализации драйвера
и доверенного userland обычный вторичный read-only mount сможет служить
отдельным тестом. Оригинальный синтетический FAT-том с публичным
неисполняемым текстовым файлом должен быть отдельным block device, не
личным диском. Штатный драйвер читает BPB/boot-sector через native
buffer cache, запрашивает logical и physical block size и имеет
fallback physical→logical, а также block count. Проверять нужно
реальные mount, lookup/read и отсутствие записи, не только подпись BPB.

## Альтернативы для штатного root-mount до Ring 3

Встроенная MOCKFS уже проверена как native smoke fixture, но это
не полноценный системный том. В таблице stock XNU только MOCKFS среди
рассмотренных встроенных типов имеет native `vfc_mountroot`; devfs,
nullfs, bindfs, routefs — нет. Direct NFS netboot уже возвращает
`ENOTSUP` в `bsd/kern/netboot.c`; HTTP netboot обращается к образу
диска и не заменяет локальный filesystem driver. `ntfs-168` из того же
[официального манифеста](https://github.com/apple-oss-distributions/distribution-macOS/blob/macos-265/release.json)
также не объявляет root-mount: [Native NTFS source](https://raw.githubusercontent.com/apple-oss-distributions/ntfs/ntfs-168/kext/ntfs_vfsops.c)
использует регистрацию без `VFS_TBLCANMOUNTROOT` и получает mount opts
через copyin. UDF не указан как отдельный OSS project в данном
манифесте. Cddafs представляет аудио-диск, а не произвольное локальное
дерево данных.

Таким образом, среди рассмотренных штатных general-purpose local OSS
драйверов этой версии HFS+ остаётся единственным подтверждённым
root-capable кандидатом: [native-hfs-feasibility.md](native-hfs-feasibility.md).
Его полный build, link, реальная kext/IOService lifecycle, ABI и native
mount остаются неподтверждёнными. Успешная компиляция FAT полезна для
отдельной будущей проверки реальной VFS, но не закрывает AMFI,
`launchd`, APFS или native root.
