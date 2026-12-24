# Отладка ранней загрузки x86_64

Сначала приведён фактический результат новой сборки из исходников, затем
карта **исторических** проб и журналов. Номера старых проб и абсолютные адреса
относятся только к старому образу. Последняя запись старого лога не доказывает,
где останавливается сегодняшняя сборка.

Текущий загрузчик использует `conservative_boot=1 kprintf_probe=0 boot_line=-v`.
Он проверяет секции Mach-O и записывает значения только в `_linux64_hook` и
`_linux64_slide` внутри `__DATA`; инструкции XNU остаются нетронутыми.
Ориентируйтесь на сообщения, добавленные при сборке XNU из исходников, и на
гостевой serial-лог. `kprintf_probe=1` отклоняется ещё до входа в ядро.
Подробности: [методика проверки](resume-2026-12-24.md).

## Текущая сборка 0024: первый ядровый тред и планировщик

Hosted XNU оставляет физические PAT/MTRR Linux; CPUID-gated проверка
реального PAT0 требует WB, mutators возвращают unsupported. Native
код не меняется. Fixture проверяет все 256 PAT0 кодировок и эквивалентный
native ход. Дополнительная чистая проверка descriptor alias (без live
переключения) подтверждает ожидаемые физические страницы KC, эффективный
NX и отсутствие чтения чужих корней.

Staged native image SHA256 `4f77ae659d1f2e50919e68c1c238ffa2e483d835b154b9887ddddb8355c43152`.
GDB hardware breakpoint `kernel_bootstrap_thread` (0xffffff80003ab170)
сработал на новом стеке, 709 upcalls. Следующий контроль
`thread_daemon_init` (0xffffff80003c3fc0) подтверждает завершение вызова
`sched_startup`. В прогоне до `bsd_init` лог подтвердил protected kernel
text, RTCLOCK calibrated, BANK/IPC и cooperative PREEMPTED. Новое
исключение #PF E=3 `_memmove+0x12` (0xffffff8000102092) при записи
15-байтной строки `commpage 32-bit` в kernel commpage VA. Это ожидаемый
VM demand-protection fault: `vm_map_protect` специально убирает W из PTE
перед первым fault для COW/VM проверок. В hosted ранний fault hook 0006
вместо XNU VM repair завершает запуск. После переключения GDTR обратно на
Linux CS остался 0x08 (Linux compat segment), hidden TR/LDTR гостя, IRQ
привёл к CS32/тройному fault. Нужно восстановить согласованные descriptor
world и штатный guest `vm_fault` для VM-ready страниц, не снимать WP и
не делать writable user commpage. Это не загрузка BSD/launchd.
Журналы: `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-first-thread-1642Z/`,
`linux-native-scheduler-1643Z/`, `linux-native-commpage-fault-1644Z/`.

## Сборка 0022–0023: программный BSP и cooperative timer

0022 инициализирует единственный реально предоставленный BSP без native
LAPIC/SIPI/NMI/real-mode trampoline; queues/prewarm и программная SMP
часть продолжают обычный путь. Таймерная модель хранит абсолютные
дедлайны в госте вместо физической LAPIC настройки. 0023 согласует
виртуальный IF get/set, обслуживает реальные pending TLB/CALL и due
`timer_intr(FALSE,0)` на проверяемых границах, без NULL аппаратного
interrupt frame, рекурсивных синхронных IPI мира и ложных CPU START/HALT.
Linux host IDLE принимает относительные наносекунды (a2=0), проверяет
контекст и ждёт максимум 1с через hrtimer; PREEMPTED добровольно уступает
CPU. Нет утверждения об асинхронном IRQ, SMP или userland preemption.

Тесты hosted BSP timer, local IPI, cooperative events, scalar host waits и
world cleanup PASS; staged image SHA256
`d159606dc2e95456802051804750b6d22a7211cedf2253e91945f30d51334840`.
Два QEMU private-stack abort/return теста проверили действительные
IDLE, PREEMPTED и сохранность guest CR3/RSP/GPR, точные маркеры и unload.
Журналы `~/w/build/xnulinux-smoke-20261224/real-xnu/events-synthetic-1637Z/`.
Реальный GDB hardware break `clock_config` (0xffffff8000350eb0) PASS;
серийный лог `Scheduler: Default of dualq`, 10ms quantum, BANK initialized,
630 upcalls. VM выключена QMP не продолжая GDB. Доказательство:
`~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-clock-config-1637Z/`.
Следующее — корректная обработка аппаратных PAT/MTRR под владением Linux
(0024), низкоуровневый переход к `kernel_bootstrap_thread`, реальная работа
планировщика/таймера. До физического хоста также обязательны согласованное
состояние CS/SS/LDTR/TR, XCR0/XSAVE и безопасная доставка NMI/IRQ.

## Сборка 0021: типизированные аллокаторы, вход в machine_init

Фактический standalone MH_EXECUTE (без prelinked kexts, imports или fileset)
имеет 1482 фиксированных `__kalloc_type` views по 64 байта и 495
переменных `__kalloc_var` по 80 байт. Проверка образа и DWARF подтверждает
их реальные границы, указатели и флаги. 0021 добавляет локальный hosted
Dynamic branch в `kalloc_type_view_parse`, строго проверяющий layout и
передающий реальные views стандартному `kalloc_type_view_copy`. Глобальный
KCFormatDynamic не переклассифицирован, native и Fileset не меняются.
Fixture реального helper/route и отрицательных случаев PASS.

Staged image SHA256 `29d18c1e08122b7fd82769f42435634cd02b3adbe8086b4f2fab30a204030d32`.
GDB аппаратный breakpoint `machine_init` (`0xffffff8000599270`) PASS;
типизированные аллокаторы и предшествующий VM bootstrap пройдены. В тесте
до `clock_config` новый #PF: `_memmove+0x12` на `physmap_base+0x2000`,
источник `_slave_pstart`, native `i386_smp_init` пытается установить AP
real-mode trampoline в невыделенную страницу. Sparse map правильно не
разрешает запись. Nested fault в `_ks_dispatch`: старые CS/SS Linux
снова misclassify trap; требуется корректное владение дескрипторами,
не ослабление RAM или native APIC. Следующий этап — hosted BSP без
физического AP startup, затем реальный механизм IRQ/таймера Linux.

`vstart returned 1` теперь преобразуется в -ECANCELED, а не успешную
загрузку модуля; test-world-run-cleanup, test-loader-ram-cleanup,
test-smoke-world-result и оба private-stack QEMU режима (abort с ожидаемым
errno и absent module; return и корректная выгрузка) PASS. Логи:
`~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-kalloc-1622Z/`,
`linux-native-smp-fault-1623Z/`. Это не завершённый XNU scheduler/launchd.

## Сборка 0019–0020: собственная RAM и VM bootstrap

Загрузчик выделяет один настоящий непрерывный RAM arena (128 МиБ в QEMU,
2 МиБ выравнивание, конец не выше 1000 МиБ). Резервированный префикс
содержит BA/EFI/DT; единственная conventional запись покрывает KC, его
bootstrap scratch и свободный хвост. `0019` проверяет контракт, ограничивает
ALLOCPAGES 8 МиБ реально выделенным диапазоном, создаёт direct map только
арены, единственный canonical alias образа и статические алиасы метаданных
и реально занятых bootstrap таблиц. Нативная карта не меняется. Host call
210 использует отдельный проверенный immutable snapshot FKI вне арены и
shared VA/PFN; не является границей изоляции для злонамеренного ring0.
CPU pinning проверяется, affinity восстанавливается после возврата.

Тесты реального loader cleanup (13 инъекций ошибок), RAM arena/EFI,
bootstrap bounds с guard pages, полной таблицы PTE, приватного ledger,
DT и Mach-O прошли. Оба модуля собраны. Staged image 0019 SHA256
`da2a8f7833bcbbc00ba54c102ec9c268eb319fcc7086f1233c8220996c8c5962`.
GDB hardware breakpoint `pmap_bootstrap` `0xffffff80005627d0` сработал;
арена `0x19600000..0x21600000`, `first_avail=0x1b091000`,
`avail_end=0x215ff000`, 2 managed regions (занятый KC и свободный хвост),
101.4 МиБ свободного хвоста; QMP выключил VM, не продолжая GDB.
Host call 210 подтвердил 25 обязательных shared mappings. Старый synthetic
world fixture требует обновления: он копировал CR3 через физический VA
Linux PT; прежний 512MiB VM отказал в выделении, а 768MiB VM воспроизвёл
#PF на таком VA. Исправленная fixture создаёт альтернативный PML4 из
точного порядка дочерних таблиц и bounded host_map, не разыменовывая
Linux PT; тест сравнивает каждый root entry с кодом загрузчика. Оба
QEMU-теста private-stack abort/return прошли (`/tmp/xnulinux-qemu.skJZl1Il`,
`/tmp/xnulinux-qemu.Zdt0aukW`); sparse карта не ослаблена.

0020 сохраняет 4К текст с WP и не освобождает legacy identity pages;
fixture DEVELOPMENT/DEBUG/RELEASE PASS. Staged image SHA256
`c3e200d3d0d784aef144cacb006f62342f38cde51bb771960f7b9fe145cd3636`.
GDB успешно остановился на `machine_startup` (0xffffff8000598cb0),
затем `kernel_bootstrap` (0xffffff80003ab9b0). При следующем тесте до
`machine_init` гость вывел `VM bootstrap done: 69 maps, 105 entries and 10 nodes left`,
554 host upcalls; новый реальный panic `kalloc_type_view_parse: couldn't parse
kalloc_type_view structs for kc_format = 2 @kalloc.c:1189` корректно
доставлен скалярным PANIC и запуск завершился с vstart returned 1.
Следующий этап — корректно распознать/разобрать подлинные типизированные
kalloc секции standalone Mach-O, не отключая allocator segregation.
Функция pmap_lowmem_finalize ещё не достигнута в реальном прогоне.
Локальные журналы: `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-arena-1614Z/`,
`linux-native-machine-startup-1616Z/`, `linux-native-kernel-bootstrap-1617Z/`,
`linux-native-vm-bootstrap-1618Z/`. Это не загрузка userland; обработка
IRQ/NMI, CS/SS и скрытых дескрипторов всё ещё требует отдельной работы.

## Сборка 0017–0018: hosted platform, вход в VM

0017 передаёт ограниченное panic-сообщение скалярными LOG_WORD и завершает
hosted запуск PANIC(0, caller), без разыменования указателя гостя Linux.
0018 не обращается к отсутствующей EFI System Table и отключает только
непредоставленные EFI runtime services. Гостевой CPU потолок берётся из
проверенного `Linux64CPUCount` (сейчас действительно один enterable BSP).
Native firmware path сохранён. Диагностический watchdog проверяет RSP
относительно собственного vmalloc-буфера и join-ится до его освобождения.
Host call 210 проверяет фактический CR3 и ожидаемые отображения, обходя
таблицы только в выделенном KC tail; никаких новых маппингов не создаёт.

Проверены DT, CPU count/EFI, PTE walker, watchdog guarded pages, Mach-O,
оба Linux-модуля. Staged native image SHA256
`87ae18e43efc0ec6701d42aa095959203df33513e8a29bd2d2895569275add50`.
В изолированной QEMU GDB hardware breakpoint на `i386_vm_init`
(`0xffffff8000582d30`) реально сработал: `max_cpus_from_firmware=1`,
`max_ncpus=1`, `machine_info.max_cpus=1`. Serial подтверждает
`KERNEL_TABLES verified live cr3=0x9825000, 103 bootstrap mappings (read-only)`.
Журналы: `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-platform-1603Z/`.

Остановились на входе в `i386_vm_init`; дальнейшая VM-инициализация не
проверена. Блокер безопасности: существующий EFI memory map описывает
произвольные низкие физические адреса как свободные, а не только реально
выделенные XNU страницы Linux. Нужен пул физической памяти, которым Linux
явно владеет от имени XNU, и карта строго этого пула/резервации, до
дальнейшей проверки pmap/VM. Не загружать экспериментальные модули в
основной Linux. Проблема CS/SS, скрытых TR/LDTR и NMI пока не решена.

## Сборка 0016: владение Machine Check

Патч 0016 сохраняет владение физическими MCA MSR, CR4.MCE и LAPIC/CMCI
за Linux. Hosted XNU не очищает физические записи ошибок, не выделяет
отдельное состояние MCA и не инициирует аппаратный Machine Check. Native
ветка сохраняет исходные операции и проверки. Реальный #MC остаётся
фатальным, асинхронная доставка #MC/NMI ещё не реализована.

`python3 -B x86_64/scripts/linux/test-hosted-mca.py <XNU source or tar>`
сравнивает реальный оригинальный и patched `machine_check.c` под UBSan:
native операции совпали, hosted не выполнил ни одной аппаратной операции.
Staged retry воспроизвёл исходный `machine_check.o` побайтно и слинковал
новый образ SHA256 `12e51b1bb4726c862fa000a7542483c79608ea0182db316f2eb33b75bcdfbc8f`.
В QEMU новая сборка дошла до 96 host upcalls, миновала MCA panic. QMP
показал `_crc32+0x55/0x63` → `_efi_get_cfgtbl_by_guid+0x5e` →
`_efi_get_rsdp_physaddr+0x10` → `_acpi_count_enabled_logical_processors+0x13`:
отсутствующий EFI System Table был интерпретирован как память с мусором,
`HeaderSize` ~0xf000ff53. Отдельно старый диагностический watchdog Linux
вызвал #PF, читая сохранённый RSP XNU вне собственного vmalloc-стека.
Обе причины требуют исправления, а не игнорирования ошибок.
Журналы: `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-mca-1558Z/`.

## Сборка 0015: калибровка TSC

После `2d79d8a` два QEMU-теста приватного гостевого стека (abort/return)
прошли. Настоящее ядро впервые вывело `Idle_PTs_init done`, затем host call
210; прежний #PF исчез. Следующее исключение #DE в `tsc_init` было
вызвано нулевым аппаратным коэффициентом MSR. Патч 0015 получает реальную
калибровку TSC от Linux через `/efi/platform:Linux64TSCFrequency` (u64 LE,
Hz, 1 MHz–100 GHz); совместимые коэффициенты шины используют виртуальную
шкалу TSC, а не физическую частоту шины. Native-путь не меняется. Тесты
`python3 -B x86_64/tests/test-hosted-dt.py` и
`python3 -B x86_64/scripts/linux/test-hosted-tsc.py` проверили фактические
байты DT, точность вычислений и некорректные данные.

Нативная staged-линковка (точно воспроизведён исходный `tsc.o`, 3588
зависимостей, три изменённых объекта) дала Mach-O x86_64 NOUNDEFS|PIE:
`d5fc3bcfa0a93bb7c6ea789c495179421c96356b175d2dd9f953ee97b03bbc31`.
В QEMU Linux передал 3187295000 Hz. Гость достиг 46 host upcalls, а снимок
регистров и обратная цепочка кадров QMP показали новый прямой `panic()` в
`mca_cpu_init+0x20b`, сообщение в образе по VA `0xffffff8000cb622b`:
`Haswell pre-C0 steppings are not supported @%s:%d`. Это не прежний #DE.
Следующий этап — обеспечить явное владение физическим Machine Check Linux,
не подменяя CPUID/stepping и не меняя нативную инициализацию MCA. Нативные
таймеры, владение дескрипторами и полноценная доставка IRQ пока не решены.
Локальные журналы: `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-tsc-1553Z/`.
Это не завершённая загрузка XNU или macOS.

## Сборка 0014

24 декабря 2026 года получено первое подтверждение загрузки LDT/TSS
на Linux-сборке XNU с исправлением `0014-linux64-x86-hib-double-map.patch`.
Линковка выполнена с сохранением существующего дерева Linux-объектов и
пересборкой изменённого `i386_init.c`, без подмены инструкций в загрузчике.

- Образ `xnu-hosted.kernel`: 24 438 384 байта.
- SHA256:
  `909b7a125c2efd91db4823c80f606b8de7507f15b0317722d135c25ade15a337`.
- Журналы этого запуска:
  `~/w/build/xnulinux-smoke-20261224/real-xnu/linux-native-hib-1537Z/`
  (`serial.log`, `qemu-debug.log`, `xnu-hosted.kernel.sha256`).
- Предыдущий Linux-образ (SHA256 начинается с `cb752836`) останавливался
  на `lldtw` в `cpu_desc_load()` с `#GP(0x30)`. Причина: двойное
  отображение `__HIB` указывало на низкие физические адреса, а не на
  выделенную Linux копию образа ядра.
- Патч 0014 строит все канонические PTE `__HIB` по реальному физическому
  адресу через `boot_args->kaddr` и относительное смещение сегмента от
  `__TEXT`, затем зеркалирует окончательные PFN после host_map. Стандартные
  разрешения исполняемого текста и NX-записываемых страниц сохранены.
  Нативный (не hosted) путь не изменяется.

В новом журнале CPU перед следующим исключением:

```text
LDT=0030 fffff6afc00aa000 00000017
TR =0040 fffff6afc00a9000 00000067
GDT=     fffff6afc00a6000 00000097
IDT=     fffff6afc000c000 00001000
```

Это подтверждает прохождение прежнего барьера `lldt` / `ltr` в
`cpu_desc_load()`: процессор использует правильные двойные отображения.
Новая точка остановки — `#PF` с кодом `0x2` (запись в отсутствующую
страницу) при `xnu_world_upcall_x86+0x12` (`pushq %rbx`). В этом запуске
RIP = `ffffffffc0604112`, RSP = `ffffff80001bed48`,
CR2 = `ffffff80001bed40`; CR3 уже переключён на Linux (`0x4c10000`).
Пролог пытается писать в стек XNU после смены таблиц, где этот VA не
отображён. Следующая задача — корректное переключение стека и сохранение
состояния обоих миров при переходе через CR3. Не использовать фиксированные
адреса из старых проб или отключать проверки для обхода исключения.

Проверка арифметики и выбора PTE отдельно воспроизводится командой:

```bash
python3 x86_64/scripts/linux/test-hib-page-map.py
```

Этот тест сам по себе не проверяет реальное аппаратное отображение; для
этого служит приведённый QEMU-журнал. Полная загрузка XNU, macOS userland и
GPU по-прежнему не подтверждена.

## Правила теста

- Не загружайте экспериментальные модули в ядро рабочего компьютера. Для
  проверки используйте одноразовую x86_64 Linux VM с перехватом serial-вывода.
  После аварии нужен новый запуск VM, а не выгрузка модулей.
- `/lib/firmware/xnu26.kernel` на рабочем компьютере не меняем. Все абсолютные
  адреса старых трамплинов в `world_x86.S` привязаны к конкретной сборке
  firmware: совпадение версии XNU само по себе **не** подтверждает их пригодность.
- Держите `panic_on_warn` включённым и храните лог отдельно для каждого запуска.
  Проверьте уже сохранённую копию лога без привилегий (команда в конце).

## Как работали пробы в старом образе

Прежде `kprintf_probe=0` подменял `_kprintf` в `ret` (обходит отсутствующий COM1).
`kprintf_probe=1` ставил 13-байтовые `movabs $target,%r11; jmp *%r11` в известные
точки, трамплин делает `SITE_PROBE` (host call `1001`, `LINUX64_CALL_SITE_TAG`),
проигрывает вытесненные инструкции и прыгает на фиксированный адрес продолжения.
`%r11` после пробы не восстанавливается — адрес продолжения должен быть не раньше
конца 13-байтового окна.

## Карта исторических меток

Идентификатор печатается в логе в hex. Добавление новых меток не меняет старые
номера.

| Метка в логе | Decimal | Место |
|---|---|---|
| `0x5` | 5 | сразу после `doublemap_init()` |
| `0x6`, `0x3f`, `0x40` | 6, 63, 64 | после `KERNEL_TABLES`, до/после `cpu_data_alloc()` |
| `0x7`, `0x41`, `0x42` | 7, 65, 66 | `site7`: до `cpu_desc_init()`, после него, после `cpu_desc_load()` |
| `0x43`–`0x46` | 67–70 | внутри `cpu_desc_load()`: GS/cdi, маска cdi, GDT/IDT, перед LDT/TSS |
| `0x47`, `0x48` | 71, 72 | после `lldt`, после `ltr` (подтверждено загрузкой) |
| `0x49`–`0x4b` | 73–75 | живые дескрипторы `KERNEL_LDT` и метка перед `ltr` |
| `0x4c`–`0x51` | 76–81 | `i386_init()`: entry, pal/tsc/rtclock, debug/mca, boot_cpu_id, timer/cpu/init_upto, `kprintf initialized` |
| `0x53`–`0x5a` | 83–90 | внутри `cpu_syscall_init()`: entry, dblmap bounds, SYSENTER_EIP, SYSENTER_ESP+CPU data, EFER, вторая проверка dblmap, ветвления, LSTAR/STAR/SFMASK |
| `0x9` | 9 | продолжение `vstart()` после описанных выше вызовов (старая метка, сейчас перекрыта `site7`) |
| `0x2d`, `0x3e` | 45, 62 | путь `cpuid_set_info()` / stub p44 |
| `0x2f`, `0x30` | 47, 48 | старые метки `cpc_early_init()` |

Не путать: старые decimal-метки `47/48` печатаются как `0x2f/0x30`, а новые
метки LDT/TSS — это decimal `71/72`, то есть `0x47/0x48` в логе.

Фазы возврата из upcall-а (логируются `phase:`):

| Фаза | Имя | Точка |
|---|---|---|
| `23` | `upcall_linux` | `fki_x86_leave()` вернулся, уже на стеке Linux |
| `74` | `upcall_fields` | поля хука сохранены в world |
| `75` | `upcall_hook` | уже на Linux-стеке, перед `xnu_hook_x86()` |
| `76` | `upcall_hooked` | `xnu_hook_x86()` вернулся |
| `5/6/7` | `load_pre_cr3` / `load_post_cr3` / `load_msrs` | внутри `fki_x86_load_state_asm()` |
| `24` | `upcall_xnu` | `fki_x86_enter()` завершён, обратно в XNU |

Фазы пишутся тредом-логгером и могут не попасть в лог при полном дедлоке.
`LINUX64_CALL_SITE_TAG` кладёт метки `hook: upcall logged`,
`hook: verbose done` и `site tag done` в ring; позднее логгер пишет их в файл. В нынешнем SITE_TAG-пути нет `printk()`.

## Историческая точка остановки

В ранее описанном запуске последней записанной меткой была `0x48`. Это подтверждает возврат из `ltr` в той сборке, но не причину остановки и не результат запуска текущего HEAD:

```text
upcall#78 a1=0x48     /* ltr вернулся, дальше нет ни фазы 76, ни 24 */
```

В том снимке видна фаза `75` (`upcall_hook`), следующая `76`/`24` в файл не попала. Это выборка, а не строгий журнал переходов. Один из найденных источников блокировки — **`fki_debug_lock`**: `xnu_hook_x86()` делал `fki_debug_log()` в
atomic-контексте world switch, а тред-логгер в это же время мог держать тот же
mutex внутри `kernel_write()`. Повторная запись в хуке блокировалась на этом
mutex и замораживала единственный CPU, на котором шёл XNU. Удаление `fsync()`
и перевод SITE_TAG-меток в dmesg убрали только часть таких записей. Удаление
`fsync()` полностью оказалось ошибкой: после аварийного ребута свежесозданный
файл оставался пустым, потому что данные жили только в page cache.

Файловая трассировка из upcall-а идёт через `fki_trace_push()`: это
ограниченный ring; тред-логгер разбирает опубликованные записи в
обычном контексте и пишет в файл. Первая запись занимает слот 0; при заполнении очередь считает `dropped`, не перезаписывая данные. В хуке SITE_TAG нет ни mutex, ни `kernel_write()`,
ни `printk()` в SITE_TAG-пути. В прежнем коде между записью `upcall#` и
`hook: upcall logged` ещё выполнялся `KERN_DEBUG printk()`; в системе с
отложенной записью отсутствие второй строки само по себе не доказывает
дедлок именно в этом вызове.
Для старого профиля ожидаемый порядок меток был: `0x48 → 0x42 → 0x53…0x5a → 0x8 → 0x4c…0x51`.

`xnu-boot.log` по-прежнему содержит `upcall#`/`KPRINTF`/`phase:`/`hook:`
(с небольшой задержкой, пока логгер разбирает ring). При инициализации модуля FKI
в файл пишется строка `fki-x86: BUILD …` — по ней видно, какая сборка создала
хвост лога (файл дописывается, а не перезаписывается). `vfs_fsync()` вернулся,
но только в тред-логгере: он сбрасывает файл после каждой пачки строк из ring
и каждые 100 мс для `phase:`. Хук по-прежнему ничего не синхронизирует.

Живой этап хука виден прямо в `phase:`-строках файла — логгер с другого CPU
печатает его каждые 100 мс, даже когда фаза не меняется:

```text
phase: 75 upcall_hook ... stage=6
```

`stage`: `1` вход в хук, `2` строка upcall в ring, `3` `hook: upcall logged`,
`4` `hook: verbose done`, `5` вход в `case SITE_TAG`, `6` `site tag done`.

Если логгер сам встал, то же состояние читается из `/proc` без записи в лог (внутри тестовой VM):

```sh
cat /proc/fki_x86_live
```

Раньше `doublemap_init()` вычислял физические адреса через
`ID_MAP_VTOP(x) = x & 0xffffffff` и предполагал образ ядра по PA `0x1a6000`.
Старый профиль использовал `build_init_pt()`, чтобы построить дерево PML4[493], где
`0xfffff68000000000 + off` → `kc_pa + off` для первых `0xc4000` байт `__HIB`,
а `site1` подменяет `IdlePML4[493]` сразу после `doublemap_init()`. Probe
`0x49`/`0x4a` подтвердили корректный дескриптор LDT.

Как читать trace, полученный старым профилем:

- `0x42` без `0x53` — остановка при возврате в XNU после upcall-а `0x42`
  (`fki_x86_load_state_asm()`) или перед входом в `cpu_syscall_init()`;
- `0x53` без `0x54` — пролог `cpu_syscall_init()` и запись `IA32_SYSENTER_CS`;
- `0x54` без `0x55` — загрузка границ `dblmap` и `setb`/`cmpq`;
- `0x55` без `0x56` — запись `IA32_SYSENTER_EIP`;
- `0x56` без `0x57` — чтение `%gs:0` и запись `IA32_SYSENTER_ESP`;
- `0x57` без `0x58` — `EFER.SCE` (`rdmsr`/`or`/`wrmsr`);
- `0x58` без `0x59` — вторая проверка `dblmap`;
- `0x59` без `0x5a` — ветвления `jae`/`jne` в cold path;
- `0x5a` без `0x8` — запись `LSTAR`, `STAR` или `SFMASK`;
- `0x8` без `0x4c` — остановка между `site7` и entry в `i386_init()`;
- `0x4c` без `0x4d` — остановка в прологе `i386_init()`;
- `0x4d` без `0x4e` — `pal_i386_init()`, `tsc_init()` или `rtclock_early_init()`;
- `0x4e` без `0x4f` — `kernel_debug_string_early("i386_init")` или
  `mca_cpu_init()`;
- `0x4f` без `0x50` — `kernel_debug_string_early("kernel_startup_bootstrap")`;
- `0x50` без `0x51` — `kernel_startup_bootstrap()`, `timer_call_init()`,
  `cpu_init()` или `kernel_startup_initialize_upto()`;
- `0x51` — последняя метка **перед** вызовом, сама по себе не подтверждает вывод. Запись `call=998 … kp=[kprintf initialized` подтверждает, что формат дошёл до хоста. Метка `0x52` (82) не установлена.

Следующая цель после этого — продолжение `i386_init()` и первые реальные
upcall-ы к устройствам хоста.

## Проверенный этап 24 декабря 2026, 17:05 UTC

Linux-native `xnu-12377.121.6` DEVELOPMENT с 0025/0026 (SHA256
`e22982451cc6463fadb516143a617545ba8cef7a206e2857b01618ab8a800157`),
QEMU TCG, один гостевой BSP. Оба изолированных fixture private-stack
abort/return прошли с проверкой GDT/IDT/TSS, CS/SS, TR/LDTR и CR0.TS.
В настоящем ядре call 210 подтвердил 29 bootstrap mappings (CR3
`0x12e84000`), call 844 подтвердил готовность дескрипторов. Два native
write-protection fault при commpage (`0xffffffca47dcf000`,
`0xffffffca47dd0000`, CS=8) обработаны XNU, после чего выполнение
дошло до RNG call 822. Linux восстановил собственный CS=0x10.
Следующий наблюдаемый сбой: RNG передал динамический guest stack
`0xffffffa179af3f57`, длина 1; legacy image-only `hx` вернул NULL, и
Linux `get_random_bytes` упал на записи. `_bsd_init` не достигнут.
Следующий этап — ограниченный общий буфер энтропии с проверкой
принадлежности гостевого статического образа, без передачи произвольных
указателей. Это не доказательство общего ring-3, асинхронных IRQ или
безопасности на реальном хосте.

## Проверенный этап 24 декабря 2026, 17:20 UTC

0027 устраняет передачу произвольных гостевых указателей в RANDOM/
WALLCLOCK. Только одна выделенная 4 KiB страница гостевого образа,
скалярные запросы и проверяемые токены завершения. Хост и ядро 0027
нужно использовать вместе; старые версии ABI несовместимы.
Четыре действительных независимых QEMU fixture (abort, return,
слишком длинный RNG, неверная длина UTC) прошли, а автономные тесты
проверили владение страницей, отказ без записи, копирование и очистку,
восстановление виртуального IF перед обращением к гостевому адресу.
Linux-native `xnu-12377.121.6` DEVELOPMENT kernel SHA256
`928d47f559c163ef6f3f56f3b7ae8de4cfe96679a31647ebde268cb54f963dd2`
достиг настоящего аппаратного breakpoint `_bsd_init`
(`0xffffff8000904120`, CPL0, CS8, один XNU BSP). Скалярные RNG вызовы
822 с длиной 1 и 4 подтверждены, никаких произвольных указателей.
QEMU остановлена на breakpoint и выключена без возобновления.
Это доказательство входа в BSD, но не завершения BSD/IOKit, монтирования
корневой ФС, запуска launchd или работы на физическом AMD CPU.

## Проверенный этап 24 декабря 2026, 17:22–17:24 UTC

Тот же образ 0027 достиг фактического аппаратного breakpoint `_vfsinit`
(`0xffffff800061e060`, CPL0); штатное ожидание IORTC/IONVRAM длилось
около минуты, _clock_boottime=0x6b2d54b3, счётчики idle/timer ненулевые.
MAC Framework и базовый IOPlatformExpert инициализировались.
Последующий тест `_IOFindBSDRoot` не достиг точки: все DLIL потоки
успели штатно выполниться, затем XNU остановился с native page fault
vector14 error0 CR2=0x78 RIP=0xffffff8000b3b40d (`_aes_encrypt_key128+0xd`).
Это обращение к полю `g_crypto_funcs->ccaes_cbc_encrypt` при отсутствующем
провайдере CoreCrypto, вероятный вызов из `tcp_tfo_init`. Linux вернул
ECANCELED и корректно остановил VM. Следующий этап — настоящий AES
backend; не подменять криптографию заглушками и не регистрировать
неполную таблицу `g_crypto_funcs`. Поиск диска и mount ещё не доказаны.

## Проверенный этап 24 декабря 2026, 17:33 UTC

0028: настоящий Linux `aes_preparekey`, `aes_encrypt`, `aes_decrypt`
через тот же проверенный mailbox; CBC/ECB, AES-128/192/256.
Три фактических QEMU fixture прошли (abort, return, недопустимые 33
блока) с эталонными векторами NIST, очисткой ключа/IV и границами
ответа. Автономные тесты гостя/хоста проверяют также цепочку CBC
через несколько чанков, in-place, отказы и отсутствие подмены
GCM/полной таблицы corecrypto. Kernel SHA256
`270422dbf1f9093646797fe5d2fdc83a2f271cf26da9682e30b4d014ae1f60d7`.
В реальном XNU `call=845 a1=0x10 a2=0x1` завершился, TCP, mbinit и
DLIL продвинулись. Следующий native fault: vector14 error2
CR2=0xffffffad7a1b4000 RIP=0xffffff80007b9274 (`_skmem_sysctl_init+0x14`),
Linux чисто вернул ECANCELED. Требуется гостевой native demand fault
для существующего законного VM-объекта; не обходить проверку карты,
не создавать произвольные PTE. До root discovery не дошли.

## Проверенный этап 24 декабря 2026, 17:48 UTC

0029: отсутствующее kernel-отображение реально существующей wired
страницы IOKit проходит узкую проверку карты, объекта, принадлежности
физической памяти и отсутствия пересечения с host-map. Штатный vm_fault
восстанавливает тот же физический кадр, права supervisor RW/NX.
0030: ранее повторный запуск обнаружил гонку
`_commpage_update_mach_approximate_time+0x1c` с первым write fault.
Теперь штатный VM подготавливает ядровые алиасы до публикации
указателей, не изменяя user RO/RX или разрешая fault в IRQ.
Точные автономные проверки обоих исправлений прошли. Native kernel
SHA256 `d9a33fc5863e640f41a1e7fc37023a68d4609b5c4210412ee2c8ed8c937d017b`
достиг `_nexus_init` аппаратной точкой остановки, что подтверждает
возврат `skmem_init` и запись системных параметров Skywalk.
Проверено `_sk_sys_objsize=16384`, один гостевой BSP. QEMU выключена
на breakpoint. Следующий отдельный загрузочный прогон того же образа
в 17:50 UTC достиг аппаратной точки `_IOFindBSDRoot`
(`0xffffff8000c02c90`), один гостевой BSP, затем выключен в останове.
Подтверждён вход в поиск корневого устройства, не успешный выбор
устройства, монтирование root или запуск userland.

## Проверенный этап 24 декабря 2026, 18:06 UTC

0031: read-only транспорт 995/994 через проверенный mailbox. Только
явно выбранный синтетический 64 КиБ образ с проверенным содержимым,
из initramfs QEMU; настоящий диск хоста не подключается.
Три фактических QEMU fixture прошли (носитель, отсутствие,
недопустимый размер чтения); Linux firmware использует временное
зарегистрированное устройство и освобождает его до входа XNU.
Kernel SHA256 `380f1e0b46c100af02e2e3ca172d3e5708e15851db277ab07145f74013aa132a`: реальный XNU зарегистрировал
`md0/rmd0`, вызвал native bdevvp/buffer/strategy, прочитал ровно
первый и последний 512-байтовый сектор (`994` offsets 0 и 0xfe00),
проверил все 1024 байта и выбрал BSD root `md0` major1 minor0.
Затем остановился до `_vfs_mountroot`: vector6 RIP
`0xffffff8000b70e42` (`IOService::setRootMedia`, отсутствует
IOBlockStorageDriver metaclass, даже при null root media).
Отдельный прогон 0030 подтвердил недетерминированное пересечение
randomized IOKit pageable map `[0xfffffffeffffe000,0xffffffffffffe000)`
с Linux host bridge; 0029 отверг такое отображение. Следующее
исправление — зарезервировать actual host-map VA в гостевом
allocator до рандомизации, не ослаблять проверку. Ни root mount,
ни userland ещё не доказаны.

## Проверенный этап 24 декабря 2026, 18:17 UTC

0032 вычисляет границу native kernel allocator по подтверждённым
host-map VA; исключаются мосты Linux, native архитектурные пределы
не изменены. 36,864 randomized native claim layouts и ограничения
ранних выделений прошли независимые тесты. 0033/0034 сохраняют штатные
переходы IOKit для настоящего null root media и обязательную проверку
классов для ненулевого root даже без assertions. 0035 добавляет
DEVELOPMENT-only witness, равный 1 исключительно после обоих
реальных sector checks и успешного cleanup. Kernel SHA256
`fcf5015d2b6bb7dd3d6c4cc1d6362aedc1398acf6ccbf712b08625ac3100d926`:
реальные `995`, `994(offset0,512)`, `994(offset0xfe00,512)`; точка
`_vfs_mountroot` достигнута аппаратным breakpoint. GDB проверил
`_linux64_smoke_ramdisk_verified=1`, `rootdevice=md0`, `rootdev=0x01000000`,
`rootvnode=0`, один BSP; QMP подтвердил отсутствие block media,
изолированная QEMU выключена при all-stop до монтирования.
Это подтверждённый конец поиска root-device, **не** успешно
смонтированная ФС и не запуск macOS userland.

## Проверенный этап 24 декабря 2026, 18:21 UTC

Тот же образ 0035 в отдельной QEMU **без диска** достиг
`_IOFindBSDRoot`, затем дважды прошёл штатный native 60s timeout
`Still waiting for root device`. Три аппаратно подтверждённые остановки
(root entry, timer, timer) показывают timer pops 50→81→105, scheduler
ticks 479→944→1412, switches 238→416→571, machine_idle 62→142→214.
Физический guest CS8/CR3 неизменны, rootvnode=0, rootdev=0;
QMP подтвердил отсутствие дисков и выключил QEMU при all-stop.
`XNUROOTWAIT:PASS_DISKLESS_ROOT_WAIT`, wall time 186.87s;
пик процесса 632.7 MiB, без swap в cgroup. Это устойчивое native
ожидание отсутствующего root device, не смонтированная ФС/launchd.

## Промежуточный этап 24 декабря 2026, 18:44 UTC

0036–0038 добавляют opt-in DEVELOPMENT-тест штатной XNU MOCKFS,
проверенный read-only носитель `md0` и наблюдаемое GDB свидетельство
успешного `VFS_ROOT`/`set_rootvnode`. Тестовый носитель — собственный
64-КиБ Mach-O, SHA256
`83c8a0099ee4d4268161e968dfe0c73e70187b72fb8b486fd4ea623b5685c82c`,
не APFS и не реальная система пользователя. Проверены native config,
выделение/откат объектов MOCKFS и генерация образа.
Первый live-прогон 0036–0038 прочитал сектор 0, затем получил #PF
в `SHA256_Init` (CR2=0x30, RIP=0xffffff8000b38f7d).

0039 использует настоящие встроенные реализации SHA-256/SHA-512;
SHA-384 без зарегистрированного подходящего провайдера отклоняется.
Независимые ASan/UBSan-тесты фактических XNU digest sources прошли,
включая NIST vectors и два хеша страниц CodeDirectory тестового Mach-O.
Линковка 1124 записей прошла (пик 138.6 MiB, без swap).
Образ SHA256 `e8ccb9db4801b302437e92f4efe28bceca12693b4d5b22a4e65734cce16e8083`:
в QEMU без block media реальные вызовы `995` и `994(offset0,512)`
повторились, прежний #PF в журнале не наблюдался. Нереализованный
`993` (CONSOLE_READ) был зарегистрирован, но после него были другие
вызовы; причина остановки не установлена. Через 160 с внешний
дедлайн прервал тест (пик 571.1 MiB, без swap). Результат INCOMPLETE:
GDB не достиг `_bsdinit_task`, QMP cleanup не успел получить финальные
регистры. Этот прогон не подтвердил монтирование.

## Проверенный этап 24 декабря 2026, 18:48 UTC

Тот же образ 0039 в отдельной QEMU достиг аппаратной точки входа
`_devfs_kernel_mount` (`0xffffff800066fe20`) после успешного
native root mount. GDB проверил `_linux64_smoke_mockfs_verified=1`,
`rootdevice=md0`, `rootdev=0x01000000` (major 1, minor 0),
`rootvnode`, `rootvp` и первый `mountlist` совпали с ненулевыми
native witness pointers. Тип корневого vnode — `VDIR` (2),
тип ФС — MOCKFS (`0x6d6f636b`), флаги `0x5001`
(`MNT_RDONLY | MNT_LOCAL | MNT_ROOTFS`). В журнале подтверждено
чтение заголовка с `md0` через `994(offset0,512)`; QMP подтвердил
один BSP, CPL0, CS8, raw IF=0, отсутствие block media, выключение
VM с exit 0 при all-stop. Аппаратные fail-safe точки перед
`_bsdinit_task` и `_load_init_program` оставались активными.
Результат PASS (1m6s, пик 566.5 MiB, без swap в cgroup).
**Штатная тестовая ФС XNU успешно смонтирована read-only;**
`/dev` ещё не монтировалась в этой проверке, запуск PID 1,
APFS и настоящий macOS userland не подтверждены.

## Проверенный этап 24 декабря 2026, 18:53 UTC

Тот же образ 0039 в отдельной QEMU дошёл до аппаратного breakpoint
`0xffffff8000903bc4` внутри `_bsd_utaskbootstrap`, непосредственно
перед native `task_clear_return_wait(task, TCRW_CLEAR_ALL_WAIT)`.
GDB подтвердил актуальный root witness MOCKFS, созданный штатным
`cloneproc` настоящий `proc` с PID 1 (не `kernproc`), отдельные task,
VM map и pmap, согласованные указатели proc/task/thread, один поток,
`task_active=1`, `ipc_active=1`, `thread_state=0x9`
(`TH_WAIT | TH_UNINT`), `task_return_flags=0x7`. Созданы отдельные
физические корни страниц PID 1: CR3 `0x17f29000`, UCR3 `0x17f28000`;
QMP/GDB показали, что активный CR3 ещё kernel `0x12e88000`,
CPL0, CS8, raw IF=0. QMP подтвердил отсутствие block media и
выключение VM при all-stop, exit 0. PASS: 1m6s, пик 555.1 MiB,
без swap в cgroup.
**Подтверждено создание native процесса PID 1 до пробуждения.**
Ни запуск его потока, ни `_bsdinit_task`, загрузка Mach-O,
user-mode и `getpid()` ещё не проверены. Перед пробуждением
нужна проверяемая регистрация/изоляция task CR3; перед `execve` —
безопасный native `copyio` и VM page fault в пользовательской map;
перед CPL3 — проверка переходов привилегий, страниц кода/стека,
дескрипторов, состояния IRQ и действительного code-signing verdict.
Не заменять эти этапы предварительным уведомлением `9100`.

## Проверенный этап 24 декабря 2026, 19:23 UTC

0040 связывает native жизненный цикл pmap с проверкой на стороне
Linux FKI: синхронные `846/847` перед первым использованием и после
снятия последних native ссылок/TLB, точное подтверждение пары PA
через существующий mailbox. Host registry использует только
проверенную принадлежащую загрузчику арену; сверяет high-half
PML4 с доверенным kernel root, исключает host bridge из restricted
root, отклоняет невалидные пары и запрещает снятие активной пары.
Новые lower-half PML4 проверяются на совпадение между full/restricted;
это не проверка всех дочерних пользовательских таблиц и страниц.
219 чистых проверок и прежние RNG/AES regressions прошли, а три
изолированных QEMU disk fixture (носитель, отсутствие, недопустимое
чтение) дали PASS. Пик сборки модулей 130 MiB, линковки 156.6 MiB.

Образ SHA256 `ca264e855710281f39bf644b561588a9c3fbc20fb929e073332ec0d23399518a`
достиг native pre-wake PID 1 (`_bsd_utaskbootstrap+0xa4`,
`0xffffff80009034b4`) и сохранил root witness MOCKFS. Host подтвердил
семь реальных событий жизненного цикла (6 register, 1 unregister,
включая повторное выделение освобождённой пары с новой generation),
пять активных пар. Текущая пара PID 1: full `0x1003b000`, restricted
`0x1003a000`, generation 6; активный CR3 по QMP ещё kernel `0xac89000`.
GDB и host независимо подтвердили арену 128 MiB
`[0x9200000,0x11200000)` и положение корней в её managed free tail.
QEMU без block media отключена при all-stop, exit 0. PASS:
65.503s, пик 580.9 MiB, без swap в cgroup.
**Подтверждена native регистрация task roots, но не переключение на
них.** PID 1 остановлен до пробуждения. Следующие этапы — безопасная
фактическая смена CR3/контекстов и native upcall из full task root,
ring-0 выполнение штатного потока, затем безопасный copyio/VM fault,
проверяемый exec и отдельный pre-user gate. CPL3, user-mode и запуск
launchd не подтверждены.

## Проверенный этап 24 декабря 2026, 19:33 UTC

Тот же образ 0040 в отдельной QEMU прошёл native пробуждение и
переключение контекста PID 1; аппаратная точка входа
`_task_wait_to_return` (`0xffffff80003a8790`) достигнута до тела
первой native continuation этого потока. GDB подтвердил актуальный
root witness MOCKFS, текущий proc PID 1, настоящие task/VM map/pmap,
согласованные CPU/thread/stack указатели, `thread_state=0x4` (TH_RUN),
`task_return_flags=0x4`, AST_BSD ещё ожидает обработки. QMP подтвердил
в CPL0 (CS8, raw IF=0) реальный hardware CR3 `0x17f2e000`, совпадающий
с native full task root и ранее принятой host парой generation 6;
kernel `0x12e89000`, restricted `0x17f2d000`. Это фактическая смена
адресного пространства, не просто регистрация CR3. VM выключена при
all-stop, exit 0; PASS: 65.643s, пик 566.7 MiB, без swap в cgroup.
**Подтверждён первый штатный запуск потока PID 1 в ring 0.**
Остановлено до continuation body, обработки AST и загрузки Mach-O.
Round-trip host upcall под новым CR3, `_bsdinit_task`, native exec,
CPL3, syscall и настоящий launchd пока не проверены. Перед переходом
к этим этапам нужны отдельные проверяемые контрольные точки.

## Диагностический этап 24 декабря 2026, 19:40 UTC

Неизменённый образ 0040 дошёл в штатном потоке PID 1 до аппаратной
точки входа `_ast_taken_user` (`0xffffff8000345ca0`), до первой
инструкции тела функции. Root witness MOCKFS сохранился. GDB/QMP
подтвердили текущий proc PID 1, AST_BSD pending, host-registered
full task CR3 `0x10041000` (generation 6), CPL0 и raw IF=0.
Однако GDB зафиксировал logical virtual IF=1 для APIC slot 0:
штатная `cli` очистила hardware IF, но не hosted VIF.
Native первая проверка `assert(ml_get_interrupts_enabled() == FALSE)`
по наблюдаемому состоянию не прошла бы; сама assertion не исполнялась,
panic не наблюдался и исправление ещё не проверено. Это диагностический
PASS достижения AST entry и подтверждения несоответствия, а не
успешная обработка AST. QMP all-stop/exit 0, 65.813s, пик 578.4 MiB,
без swap в cgroup. Следующая проверка — согласование hosted VIF на
native входе AST при сохранении raw IF=0, затем отдельное подтверждение
native AST/`_bsdinit_task`. Mach-O exec, CPL3 и launchd не проверены.

## Проверенный этап 24 декабря 2026, 19:52 UTC

0041 синхронизирует hosted VIF в штатном `return_from_trap` перед
каждым вызовом `ast_taken_user`: raw `cli`, существующий
`ml_set_interrupts_enabled(FALSE)` только при `linux64_hook`.
Этот disable-путь не включает physical IRQ, не вызывает host poll
и не меняет saved user state. Native путь без hook сохранён.
Независимый mock-тест прошёл; пересобрана одна assembler TU,
исходный объект воспроизведён byte-for-byte, HIB section не изменена.
Линковка 2.206s, пик 151.2 MiB.

Образ SHA256 `12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`
достиг той же аппаратной точки входа `_ast_taken_user`
(`0xffffff8000345ca0`) в native PID 1 с root witness MOCKFS и
активным зарегистрированным full CR3 `0x1003f000` (generation 6).
На BSP/APIC slot 0 одновременно подтверждены raw IF=0 и VIF=0,
CPL0, CS8. Таким образом, **исходное несоответствие IF/VIF устранено
на реальном входе AST**. QMP all-stop/exit 0, PASS: 65.623s, пик
570.4 MiB, без swap в cgroup. Остановлено до первой native assertion
и тела AST; этот тест не доказывает обработку AST, последующий host
upcall под task CR3, `_bsdinit_task`, Mach-O exec, CPL3 или launchd.

## Проверенный этап 24 декабря 2026, 19:58 UTC

Тот же образ 0041 SHA256
`12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`
дошёл до штатной аппаратной точки входа `_bsdinit_task`
(`0xffffff80009034e0`). GDB подтвердил актуальный root witness
MOCKFS, native PID 1, kernel stack и фактическую цепочку native
вызовов `return_from_trap → ast_taken_user → BSD AST → bsdinit_task`.
Вызван обработчик AST_BSD (`reason=0x80`); CPU/thread AST очищены,
`bsd_init_done=1`. QMP подтвердил CPL0, CS8, raw IF=0; hosted VIF=1
на BSP slot 0, как требуется внутри native AST handler. Реальный
hardware CR3 `0x17f23000` совпадает с зарегистрированным full root
generation 6 (kernel `0x12e89000`, restricted `0x17f22000`).
QMP all-stop/exit 0, PASS: 65.624s, пик 570.8 MiB, без swap в cgroup.
**Подтверждена native обработка BSD AST до входа в `bsdinit_task`**
(первая инструкция тела target ещё не выполнена). Не подтверждены
завершение этого обработчика, `load_init_program`, native exec,
проверка подписи исполняемого образа, CPL3 или настоящий launchd.

## Диагностический этап 24 декабря 2026, 20:11 UTC

Неизменённый образ 0041 (SHA256
`12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`)
в отдельном прогоне не достиг `_load_init_program`
(`0xffffff800093a710`). Фактический kernel #PF: vector 14, error 0,
CR2 `0x1c0`, RIP `0xffffff8000c033df`. Дизассемблирование точного
образа отождествляет инструкцию с `_IOCurrentTaskHasEntitlement+0x3f`,
косвенным вызовом `amfi` callback через `*0x1c0(%rcx)` после
загрузки `_amfi`; адрес ошибки указывает на NULL AMFI provider.
Конкретный native caller запроса entitlement пока не установлен.
XNU штатно прервала hosted run через panic/upcall_abort,
`XNUSMOKE:REAL_LOAD_RETURN errno=125`, host Linux завершил VM.
Результат INCOMPLETE (74.002s, пик 574.4 MiB). Не было достигнуто
целевое место; успешная загрузка Mach-O, проверка подписи, user-mode
и launchd не подтверждены. Следующая диагностика — точный caller и
поддерживаемая, fail-closed реализация отсутствующей зависимости;
не отключать проверки и не подменять entitlement verdict.

## Инвентаризация зависимостей 24 декабря 2026, 20:37 UTC

Read-only инвентаризация разрешённых системных файлов локальной
установки: macOS 26.7.2, build 25G332 (тот же build на HFS).
Подтверждены метаданные следующих x86_64 артефактов:

| Артефакт | Размер, байт | SHA256 |
| --- | ---: | --- |
| BootKernelExtensions.kc | 67600384 | `96c12f421a8e99580b5015dfd39877df38ecde9b9e056b8ccd28f15847bca35c` |
| SystemKernelExtensions.kc | 369213440 | `4b2fea2a43852a0c8acd07132d3ea09c1bbef85d5a37439f05d5dc1899330fd9` |
| kernel | 19008056 | `a91aad0da9d0a2f545c06859524bb048f4e2e392e46aa12da9fabe652081be53` |

Embedded kernel в KC: Darwin 25.6.0,
`xnu-12377.161.15.701.48~2 RELEASE_X86_64`. Текущий hosted kernel —
`xnu-12377.121.6 DEVELOPMENT_X86_64`. В BootKC на HFS подтверждено
наличие настоящих AppleMobileFileIntegrity/AppleImage4 и их
объявленных зависимостей. Это инвентаризация содержимого, не
подтверждение подписи, совпадения private ABI или совместимой
инициализации. Извлечение и загрузка исполняемого кода не выполнялись.
Смешивать эти KCs с текущим hosted DEVELOPMENT kernel нельзя без
подтверждения точной совместимости. В текущем hosted запуске AMFI
provider по-прежнему отсутствует; native entitlement/code-signing
политика на этом этапе не менялась. Raw system binaries не включаются
в исходный репозиторий.

## Независимые регрессионные проверки 24 декабря 2026, 20:46 UTC

Точный образ 0041 SHA256
`12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`
в отдельной diskless QEMU прошёл штатный XNU power-on self-test
`#18 xnu.vm_tests` (`kernPOST=1 kernPOST_config=18_18`). Это native
тест VM до BSD: GDB подтвердил выбранную запись таблицы, результат
`retval=expected=1`, action 2, фактическое время начала/конца и
пропуск остальных 19 тестов. QMP и FKI подтвердили kernel CR3,
исходные таблицы/дескрипторы, отсутствие block media, rootvnode=0,
initproc=0, AMFI=0 и отсутствие opt-in task root fixture; all-stop,
exit 0. PASS: 13.241s, пик 566 MiB, без swap в cgroup. Этот результат
не означает полного прохождения всех XNU POST или запуска BSD/PID 1.

В 20:50 UTC тот же образ прошёл ещё два штатных BASIC POST, каждый
в отдельной diskless QEMU до BSD, с выбором единственного теста:

| Native POST | Проверка | Wall time | Пик памяти |
| --- | --- | ---: | ---: |
| `#10 xnu.bitmap_post_test` | Малые heap-выделения, битовые операции, поиск/итерация и арифметика bitmap | 12.610s | 553.4 MiB |
| `#19 xnu.counter_tests` | Сохранение раннего per-CPU scalable counter (инкремент на `STARTUP(PMAP_STEAL)`; ожидается 1) | 12.685s | 569.7 MiB |

Обе записи native таблицы подтвердили `action=2`, `retval=expected=1`,
ненулевое время выполнения и пропуск именно остальных 19 POST. QMP/FKI
подтвердили diskless kernel state до BSD (initproc/rootvnode/AMFI=0,
task root fixture отключён), shutdown exit 0; оба прогона без swap
в cgroup. Это три независимо подтверждённых native POST (#10, #18,
#19), а не результат полного набора; user code не исполнялся.

Отдельный host-only ASan/UBSan-тест
`x86_64/scripts/linux/test-native-codedirectory-integrity.py` проверил
настоящие XNU `cs_validate_blob/codedirectory/csblob`, `hashes` и
`cs_validate_hash` из `ubc_subr.c` с реальными структурами CodeDirectory
и SHA-256 (0039/LTC). Все 895 проверок усечения внешних и вложенных структур (буферы
точного размера, ASan/UBSan без восстановления после ошибки) и отдельные
некорректные структуры отклонены; хеши обеих исходных страниц совпали,
изменённые байты дали `CS_VALIDATE_TAINTED`, отсутствующие хеши — false,
частичная страница с несовпадающим хешем — NX и TAINTED. Адаптеры
типов и ограниченная проекция `cs_blob` существуют только внутри
теста; никакой production blob не создаётся, не привязывается к vnode,
никакая политика/AMFI не регистрируется и Mach-O не исполняется.
**Подтверждена проверка структуры и целостности, не доверие к подписи
или разрешение exec.** Отсутствие точно совместимого настоящего
AMFI provider остаётся блокером native загрузки PID 1.

## Что ещё не работает

- Обычный диск (`LINUX64_CALL_DISK_RW`/`_SIZE` = `820/821`) ещё не
  реализован. Ramdisk (`LINUX64_CALL_RAMDISK_RW`/`_SIZE` = `994/995`)
  реализован только для явно выбранного проверенного read-only smoke
  носителя; произвольные диски и запись не поддерживаются.
- Нет native подключения APFS: локальные системные KC найдены,
  но нужен совместимый с hosted XNU стек APFS и доверенной инициализации;
  read-only инвентаризация локальных файлов это не заменяет.
- Инъекция IRQ/timer, полный ring-3 и графика (i915/framebuffer) — отдельные
  задачи после успешного раннего старта.

## Разбор сохранённого лога без загрузки модулей

На обычном Linux можно проверить **ранее сохранённую** доступную для чтения копию:
```sh
python3 x86_64/scripts/summarize-boot-trace.py xnu-boot.log
python3 x86_64/scripts/summarize-boot-trace.py --json --require-kprintf xnu-boot.log
python3 -B x86_64/tests/test_boot_trace.py
```
По умолчанию учитывается только хвост после последнего `fki-x86: BUILD`: файл может
содержать несколько запусков. Анализатор отдельно показывает последний SITE_TAG
на входе, последнюю запись обработчика `site tag done`, выборочную фазу и
факт upcall-а `kprintf initialized`. Записи ring сбрасываются позже снимков фазы,
а последняя строка не доказывает причину остановки. `--require-kprintf` возвращает
1, если такого сообщения нет; лог без заголовка отвергается (2). Для известного
фрагмента одного запуска разрешён явный `--fragment`. Даже успешная проверка не
означает завершённую загрузку XNU или macOS.
