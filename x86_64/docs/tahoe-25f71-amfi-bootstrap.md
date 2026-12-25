# Штатная инициализация AMFI в Intel Tahoe 26.5 (25F71)

Подтверждённая точка входа для AMFI — ранняя загрузка Apple security
extensions из BootKC. В исследованной Intel BootKC от 25F71 присутствуют
AMFI 1.0.5, AppleImage4, CoreTrust, corecrypto и CoreAnalyticsFamily.
Зависимости и версии зафиксированы в [инвентаризации BootKC](tahoe-26.5-kc-dependency-inventory.md).
Порядок их запуска определяют штатные зависимости OSKext и bootstrap.

## Путь от BootKC до проверки запуска

1. **Коллекция в загрузочном контексте.** Intel `i386_slide_and_rebase_image`
   различает самостоятельное ядро и ядро внутри `MH_FILESET`. В случае
   коллекции XNU получает её внешний заголовок от загрузчика, регистрирует
   `KCKindPrimary` через `PE_set_kc_header` и обрабатывает перенос адресов.
   На входе должны быть корректные отображения коллекции, fixups в
   ожидаемом XNU состоянии и проверенное происхождение загруженных байтов.
   Текущие этапы hosted-разбора и копирования сегментов сами по себе этих
   условий не подтверждают. [Intel startup, XNU 12377.121.6](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/i386/i386_init.c)
2. **Регистрация OSKext.** `InitIOKit` запускает `OSlibkernInit`, после чего
   вызывает штатный хук регистрации startup extensions.
   `KLDBootstrap::readStartupExtensions` берёт `__PRELINK_INFO,__info`
   из primary KC и передаёт записи в OSKext. На этом этапе загружаются
   kernel external components, включая объявленный в BootKC corecrypto.
   [InitIOKit](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/iokit/Kernel/IOStartIOKit.cpp),
   [bootstrap](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libsa/bootstrap.cpp)
3. **Политика MAC и провайдеры.** `mac_policy_initmach` вызывает
   `KLDBootstrap::loadSecurityExtensions`. Она выбирает Apple-компоненты
   с `AppleSecurityExtension=true` и передаёт их в
   `OSKext::loadKextWithIdentifier` для загрузки с зависимостями.
   На диагностическом запуске нужно наблюдать успешную штатную
   регистрацию `amfi`, `libCoreEntitlements` и `img4if` до
   окончания раннего bootstrap. [MAC startup](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/security/mac_base.c),
   [AMFI interface](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/libkern/amfi/amfi.h)
4. **Trust cache и exec.** Затем штатный startup инициализирует trust cache,
   загружает статические данные доверия и доходит до lockdown. Для
   проверки исполнения нужно отдельно наблюдать результат настоящего
   entitlement-запроса и вердикт штатного `exec` на разрешённом тестовом
   образе. Факт регистрации провайдера и наличие хеша объекта не дают
   такого вердикта. [XNU startup](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/kern/startup.c),
   [trust cache](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/kern/kern_trustcache.c)

## Какие входы нужны проекту

- Для контрольного запуска нужен штатно установленный Intel **25F71** с
  комплектом BootKC, парной SystemKC и относящимися к этому загрузочному
  снимку данными доверия. Обе коллекции извлечены из локального установщика
  25F71, и их парность подтверждена по метаданным. Для данных доверия
  найдены ссылки в манифесте. Отдельная локальная инвентаризация установленной
  системы относится к **25G332**. [Инвентаризация установщика](tahoe-26.5-offline-inventory.md)
- Парность проверяется по конкретным полям. XNU сохраняет
  `_PrelinkKCID` primary BootKC и сопоставляет с `_BootKCID` в
  SystemKC. Проверенный `_PrelinkKCID` 25F71 и команда сверки указаны в
  [инвентаризации BootKC](tahoe-26.5-kc-dependency-inventory.md#сопоставление-bootkc-и-systemkc).
  Обычный Mach-O `LC_UUID` записывается отдельно. Apple
  документирует совместную генерацию Intel BootKC и SystemKC. Для
  сборки исследовательской пары через `kmutil` нужна соответствующая
  установленная среда macOS и отдельная проверка private ABI. Stock
  `25F71 RELEASE_X86_64` и hosted `DEVELOPMENT_X86_64` имеют разную
  конфигурацию. [Проверка UUID в OSKext](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/libkern/c%2B%2B/OSKext.cpp),
  [документация сборки Intel XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/README.md#intel-mac-install-and-run)
- Для штатного варианта hosted-порта сперва нужно подтвердить происхождение
  и совместимость полного комплекта, затем передать его существующему
  XNU bootstrap с включённым контролем подписей, прав и доверия.
  Следующая контрольная точка — успешное чтение primary KC и
  соответствующих записей OSKext до `mac_policy_initmach`, затем
  ненулевые интерфейсы провайдеров и успешный штатный trust-cache init.
  Уже зафиксированная остановка hosted 0041 перед entitlement-запросом
  показала пустой указатель AMFI. [Свидетельства Ring 3](ring3-evidence.md)
- Найден комплект KDK точного релиза 25F71 для символикации, проверки
  ABI и breakpoint-ов; внутренняя подпись пакета Apple проверена.
  Комплект для штатной загрузки и его политики берутся из той же
  установленной системы.
  [Метаданные KDK](tahoe-storage-and-kdk.md#exact-kernel-debug-kit-and-signed-metadata),
  [документация Apple о KDK](https://developer.apple.com/documentation/apple-silicon/debugging-a-custom-kernel-extension).

Сейчас путь доказан по исходникам XNU и метаданным точной BootKC. Реальная
регистрация AMFI в hosted-ядре и положительный штатный вердикт exec
остаются открыты.

## Установленные блокеры hosted 0041/0044 (аудит 25 декабря)

Сохранённые результаты 24 декабря подтверждают причину остановки.
Ядро 0041 SHA-256
`12e2f5746a782f87b0db54d5844914d171d8072588a91d69dcc088b8f4214b3c`
достигло настоящего `bsdinit_task` PID 1 (ещё CPL0). Следующий прогон
зарегистрировал `Can't read booter memory map.` и
`linux64: no image4/AMFI interface, trust cache runtime skipped`.
Первое сообщение соответствует штатному `readBooterExtensions`,
когда отсутствует запись `/chosen/memory-map` в IODeviceTree.
Затем произошёл kernel #PF, vector 14, error 0, CR2=`0x1c0`,
RIP=`0xffffff8000c033df` (`IOCurrentTaskHasEntitlement+0x3f`,
по символам и инструкциям самостоятельно собранного открытого ядра).
Причина — нулевой указатель AMFI. Точный вызывающий код не
установлен: отладчик потерял соединение до `load_init_program`.
Это отсутствие необходимого провайдера, а не неуспех его штатной
регистрации в настоящей BootKC. [Свидетельства тестов](boot-debug.md).

В точном образе 0044 (SHA-256
`a4f714d115c06c7ec919682c7381d55d480cee615569a9d8316bc4bd55ad7dda`)
повторный read-only разбор Mach-O подтвердил x86_64 standalone
MH_EXECUTE, 21 load command (5 568 байт), отсутствие fileset members
и нулевой размер `__PRELINK_INFO,__info`. Проверенный serial
(SHA-256 `25334a9ef14593ab8c992c811d88be25e6f400f699dfd34729505220334f9a40`)
содержит те же сообщения `Can't read booter memory map.` (строка 649)
и `linux64: no image4/AMFI interface, trust cache runtime skipped`
(строка 707). Следовательно, успешный read-only тест данных Mach-O
на 0044 не загрузил настоящий primary KC с security extensions.
Он остановлен до PID 1; предыдущий #PF относится только к 0041.
[Свидетельства 0044](native-machodiag-evidence.md).

**Граница совместимости:**

- Парность Intel 25F71 BootKC/SystemKC подтверждена метаданными, но
  в [xnu_main_x86.c](../xnu-ko/xnu_main_x86.c) загрузчик требует
  специальный hosted ABI: `_linux64_hook`, `_linux64_slide` и
  исполняемый entry point. Разбор MH_FILESET не делает оригинальную
  RELEASE BootKC готовым входом hosted DEVELOPMENT XNU. Не доказаны
  корректные collection fixups, private ABI и происхождение
  переданных загрузчиком штатных trust assets.
- Повторная read-only сверка официального архива XNU
  (SHA-256 `3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c`)
  подтвердила наличие legacy CoreEntitlements headers, но отсутствие
  `CoreEntitlements/V2/API.h`, `CoreEntitlements/V2/Kernel.h` и
  `TrustCache/API.h` в EXTERNAL_HEADERS. Локальные декларации
  [0009](../patches/0009-trustcache-api-stub.patch) и
  [0010](../patches/0010-sdk-header-stubs.patch) нужны только для
  компиляции; точный ABI настоящих runtime-провайдеров не установлен.
  Теперь наличие exact-release KDK 25F71 подтверждено: его внутренний
  XAR подписан Apple Software Update, а все 164 заявленных члена
  проверены по подписанному TOC. В main/SDK BOM присутствуют все три
  указанных заголовка и `CodeSignature/Entitlements.h`. Из проверенных
  payload выборочно извлечены эти четыре и 11 связанных KDK headers;
  все 15 файлов (106 878 байт) повторно сверены по SHA-256.
  Шесть source-only проверок clang-24 прошли; затем с подлинными
  заголовками успешно собраны отдельные x86_64 MH_OBJECT
  `amfi.o`, `kern_trustcache.o` и `kern_exec.o`. Трассы includes
  подтверждают соответственно 13/13/15 KDK и 11 неизменённых
  публичных CoreEntitlements legacy headers в каждом случае,
  без прежних целевых заглушек. Дополнительно собраны 43/43
  изолированных единицы из прежней сборки, включая C++:
  всего 46 из наблюдаемых 49 потребителей; три позднее изменённые
  единицы в этот тест не вошли. Изначальные объекты не заменены,
  линковка и запуск этих кандидатов не выполнялись. Это подтверждает доступность
  точных деклараций и их применимость к компиляции этих единиц,
  но не private runtime ABI и не наличие настоящих провайдеров
  в hosted-ядре. KDK не является доказанной цепочкой загрузки или
  реализацией отсутствующих компонентов. Сверена метаинформация
  точного DEVELOPMENT reference
  (UUID `AB4067E1-8122-3A6A-9880-9D849D1B82EF`); CTF v4 обнаружен,
  но пока нет подтверждённого декодера для сравнения layout.
  [Метаданные и результаты компиляции](tahoe-storage-and-kdk.md#selective-header-extraction-and-compile-only-evidence).
- Отдельная чистая hosted сборка через 0044 с этими KDK headers
  впоследствии полностью скомпилировалась и слинковалась:
  DEVELOPMENT_X86_64, 24 471 768 байт, SHA-256
  `25c875807d4e6022400b22d15a560977ba3092dfe05da97c3a5c7ba0f0a49d43`.
  Общий SDK всё ещё имеет метаданные 10.15; это не подтверждает
  полную совместимость Apple 26.5 private ABI. Новый образ
  впоследствии повторил native data-only диагностику 0044 (31/31
  значений, CPL0 до PID 1, NOEXEC). В serial всё ещё наблюдаются
  отсутствие booter memory map и AMFI/Image4; провайдер не
  инициализирован. Отдельно проверен и извлечён официальный SDK
  26.5 (25F70), но в нём нет необходимых `libcc_kext` и private
  kernel inputs. Подлинный source-built libfirehose candidate
  воспроизводим; имена 11 imports разрешены на уровне символов.
  Затем отдельная чистая сборка **PASS** с официальным SDK 26.5,
  проверенными KDK headers, firehose и подлинным compiler-rt
  builtins вместо отсутствующего `libcc_kext`: 24 472 760 байт,
  SHA-256 `5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`,
  неразрешённых символов нет. Повторный native тест 0044 прошёл
  31/31 (CPL0 до PID 1, EACCES, исходные 1 208 байт); теперь
  штатная инициализация Firehose сообщает 16 chunks / 8 io pages,
  вместо прежней ошибочной 1/1. Это не тест полноценной службы
  логирования. Serial по-прежнему сообщает отсутствие booter
  memory-map и AMFI/Image4. Линковка и эта диагностика не подтверждают
  private runtime ABI или регистрацию настоящего AMFI.
  [Свидетельства чистой сборки](tahoe-storage-and-kdk.md#clean-hosted-0044-build-with-genuine-kdk-headers).
  [Сборка с официальным SDK](tahoe-storage-and-kdk.md#clean-hosted-0044-build-with-the-official-sdk-265).
- Существующая в 0003 отсрочка trust-cache init предназначена для
  диагностики без провайдеров. Возврат из инициализации или отметка
  «вызвана» не доказывают установленный runtime и валидные
  trust assets. Публичная процедура custom XNU в
  [Intel README](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/README.md#intel-mac-install-and-run)
  требует изменения политики загрузки; она не устанавливает
  поддерживаемый путь сохранения штатного доверия для hosted XNU.

Отдельный host-only `test-securedt-memory-map.py` прошёл
на настоящем hosted DT builder и pinned stock SecureDT lookup/
итераторах: исходный 392-байтный буфер не изменён; отдельная
448-байтная инертная копия содержит только имя узла
`/chosen/memory-map`. Проверены три калибровки и точные wire bytes.
Этот host-only тест сам по себе не менял production builder; в fixture нет booter
driver descriptors, адресов или данных доверия. Это проверка
структуры DT без IOKit registry, kext и trust initialization.

### Нативная проверка name-only discovery OSKext

Отдельный opt-in QEMU тест с host modules из исходников
`13d627dd3428f0838c1c8b6ac56919c470d7ccab` и ранее проверенным
SDK 26.5 ядром SHA-256
`5780bb664150be3ec2930072a87dbcd7ab0b039ec02e99303be3388e1f5b4cbc`
прошёл (**PASS**). Native DT размером 448 байт был дополнен
инертным узлом `/chosen/memory-map` с единственным свойством
`name`, а не booter driver descriptors или доверенные данные.
Наблюдались пять фаз штатного discovery: найден настоящий
ненулевой узел, словарь насчитывает ровно одно свойство,
`name` является OSData из 11 байт (строка `memory-map` с
терминатором, alias совпал), штатная проверка префикса Driver
не нашла совпадения и итератор завершился. Driver keys: 0.

Аппаратная остановка RIP `0xffffff80012de65f`, CPL0, CS8,
RFLAGS `0x82` (IF=0), `initproc=0`, до MAC/PID 1 и монтирования
root. QMP до запуска и на остановке подтвердил отсутствие
block devices. QEMU exit 0; время сервиса 7.423s, пик 533.2 MiB,
swap 0. Это native нахождение и обход пустого в отношении
драйверов словаря через штатный код, а не регистрация kext,
сборка настоящей primary KC или инициализация AMFI.
Обычная сборка не получает настоящих booter descriptors/trust
assets из этой отдельной name-only fixture.

| Проверенный input / результат | SHA-256 |
| --- | --- |
| FKI module | `0e479e2982e4d504950b7c9bec776fa1e84f1e57c1cdb2c19c328668671ec9e1` |
| XNU module | `4c35e936b4fdd38e337269abfd21d80e8b35e1d2f1569cd530a31f92632840ef` |
| Профиль native-map | `28044e875d26437bd5aa4d109b99d55187bfa8e3f899f728ed84aa060597b2cd` |
| Result | `8df34223ce71bc67e67eb3c711d5e4660ce9fb807c02900d3dab7c7697435570` |
| Serial | `aad247d315973896dc23ffdb200c820193882df4eadadbccb0349dfe89af2091` |
| GDB | `832224ace0125cd7d6779e4a4fcad0a8c3ae489c03aec2d3f62dedb6524b2997` |

**Следующая контрольная точка:** получить доказанный совместимый
комплект подлинных ABI-входов и штатно установленный точный 25F71 с
парными KC и соответствующими root/snapshot/trust assets из
разрешённого источника. Затем наблюдать штатное чтение коллекции,
OSKext и подлинные однократные регистрации AMFI, CoreEntitlements
и Image4 до завершения bootstrap; отдельно подтверждать успешный
trust-cache init и настоящий entitlement/exec-вердикт. До этой
точки нативный CPL3 не разрешён и системный userland не проверен.
Этот аудит не меняет политику, не загружает закрытые компоненты и
не предлагает подмену отсутствующего провайдера.
