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
- KDK точного релиза пригодится для символикации, проверки ABI и
  breakpoint-ов. Комплект для штатной загрузки и его политики берутся
  из той же установленной системы. [Документация Apple о KDK](https://developer.apple.com/documentation/apple-silicon/debugging-a-custom-kernel-extension)

Сейчас путь доказан по исходникам XNU и метаданным точной BootKC. Реальная
регистрация AMFI в hosted-ядре и положительный штатный вердикт exec
остаются открыты.
