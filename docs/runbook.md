# Развёртывание и диагностика lab-saas

## Платформа

Проверенный стенд — выделенная amd64 VM, Debian 13.8, ядро `6.12.118+deb13-amd64`, 8 vCPU, около 15 ГиБ доступной памяти и 108 ГиБ свободного места перед развёртыванием. Это фактические ресурсы, минимальные требования по памяти отдельно не измерялись.

| Компонент | Проверенная версия или назначение |
|---|---|
| Docker CE | 29.10.1 |
| Containerlab | 0.83.0, commit fb20edd45 |
| FRR | `quay.io/frrouting/frr:10.7.1`, внутри `10.7.1_git` |
| Образ | `sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2` |
| Python | 3.13.5, только стандартная библиотека. Для `os.setns` нужен Python 3.12+ |
| iproute2 и tc | 6.15.0, libbpf 1.5.0 |
| Утилиты | bash, iputils-ping, util-linux (nsenter), tcpdump, Git 2.47.3 |

На выделенной VM нужны VRF, Linux bridge с VLAN filtering, VXLAN, bonding 802.3ad, 802.1Q и veth. Для TC используются flower, matchall, pedit, csum, mirred, skbedit, gact, fw и HTB. Ядро и iproute2 должны поддерживать `coupled_control`. Сценарий использует `bash`, `sysctl` и права root. Сетевые команды исполняются через `nsenter -n` в сетевом пространстве выбранного контейнера.

## Чистый запуск

Скопируйте каталог `lab-saas` на Linux VM. Из его родительского каталога выполните команды ниже. Имя топологии `saas26` задано в inventory.py. При наличии работающих контейнеров начните с `sudo python3 lab.py status`.

```bash
cd lab-saas
uname -r
docker version --format '{{.Server.Version}}'
containerlab version
python3 -V
sudo sh -c 'ip -V && tc -V && command -v bash sysctl nsenter bridge ping tcpdump'
sudo ip link help bond 2>&1 | grep coupled_control
# После загрузки модулей lsmod показывает их имена. Встроенные функции ядра в список не входят.
lsmod | grep -E 'bridge|vxlan|vrf|8021q|bonding|sch_htb|cls_|act_'
python3 render.py --check
sudo python3 lab.py up
sudo python3 lab.py status
```

Если тег указывает на другой digest, проверить происхождение образа. Проверенный образ можно получить явно и присвоить тег в чистой среде, где он ещё не занят.

```bash
img=quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2
docker pull "$img"
docker tag "$img" quay.io/frrouting/frr:10.7.1
```

`up` проверяет отсутствие конфликта имён `clab-saas26-*`, сверяет генерацию и digest, вызывает Containerlab, сверяет метки и network namespace, затем создаёт L2/L3 устройства, загружает и проверяет FRR через `vtysh -C`. Готовность означает восемь соседств IPv4 и восемь EVPN на обоих концах. За этим следует пауза для LACP и старта ES. Для узлов принят `network-mode: none`, ненужная Docker management network пропускается.

Изменения топологии вносятся в [inventory.py](../inventory.py) и [render.py](../render.py). Перед изменением имён или состава узлов остановить старую топологию её штатной командой. Затем запустить `python3 render.py` и `python3 diagram.py`, проверить diff, пересоздать стенд. Ручной `write memory` внутри контейнера не меняет исходные файлы.

## Наборы проверок

| Команда после `sudo python3` | Действие |
|---|---|
| `verify.py --only base` | Кабели, eBGP, iBGP, ECMP, jumbo, L2/L3, изоляция, RT и захват VNI |
| `verify.py --only mh` | LACP, ES, Type‑1/4, Type‑2 и FDB, известный unicast, холодный MAC, BUM и возврат |
| `verify.py --only mc` | Пара LACP, служебные /32, повторное изучение ARP после целевой очистки соседей VLAN 220, UDP |
| `verify.py --only oob` | ICMP и TCP с ops, отрицательные пробы из RED и BLUE |
| `verify.py --only qos` | Две серии перегрузки по 4 с. Проверка внешнего DSCP на leaf-1 и перестановка prio |
| `verify.py --only maintenance` | Три вывода и возврата leaf-2, каждый с двусторонними пробами 3 мс |
| `verify.py --only failures` | Обслуживание и семь резких отказов с восстановлением |
| `verify.py --failures` | Полный набор функциональных и отказных испытаний на развёрнутом стенде. |

Запускайте по одному набору за раз: тесты отказов меняют состояние портов, а тест QoS создаёт нагрузку на общий выход. `--out runs/measurement-01.json` задаёт уникальный путь. Существующий отчёт не перезаписывается. Все статусы и измерения доступны до остановки стенда и после неё.

```bash
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["results"]; print(*[(k,v["status"]) for k,v in d.items()],sep="\n")' evidence/freeze/cycle-2.json
```

Проверить поставку без вмешательства в стенд можно из корня проекта.

```bash
python3 check.py
python3 -m unittest -v test_checks
sha256sum -c evidence/freeze/runtime.sha256
(cd evidence/freeze && sha256sum -c SHA256SUMS)
(cd evidence/release && sha256sum -c SHA256SUMS)
(cd evidence/final && sha256sum -c SHA256SUMS)
```

Если изменились файлы стенда после приёмки, check.py сообщит о расхождении хешей. При повторении опыта используйте новый путь в runs/ и сравнивайте статусы по ID.

## Диагностика

Из корня проекта создать две shell-функции в текущей сессии.

```bash
v() { sudo python3 lab.py vty "$@"; }
n() { sudo python3 lab.py ns "$@"; }
```

**Underlay и соседства.** На leaf-3 должны быть два eBGP-соседа, два iBGP-соседа и два nexthop до leaf-1. В первом ping передаются 9188 байт данных, 8 байт ICMP и 20 байт IPv4.

```bash
v leaf-3 'show bgp ipv4 unicast summary' 'show bgp l2vpn evpn summary'
v spine-1 'show bgp l2vpn evpn summary'
v leaf-3 'show bgp ipv4 unicast 10.255.0.11/32'
n leaf-3 ip route show 10.255.0.11/32
n leaf-3 ping -I eth1 -M do -s 9188 -c 3 10.0.0.4
n srv-2 ping -M do -s 8972 -c 3 10.10.20.13
```

**Услуги.** Проверить VLAN на портах, соответствие VXLAN и SVI, MAC/IP, IMET и Type‑5. У leaf-4 VNI 50001 привязан к vlan901, 50002 к vlan902. На leaf-1 внешняя 198.51.100.0/30 видна только в 1001.

```bash
v leaf-4 'show evpn vni 50001' 'show evpn vni 50002'
v leaf-1 'show bgp l2vpn evpn route type 2' 'show bgp l2vpn evpn route type 3'
v leaf-1 'show bgp l2vpn evpn route type 5'
n leaf-3 bridge vlan show
n leaf-3 ip -d link show dev vx10110
n leaf-1 ip route show table 1001
n leaf-1 ip route show table 1002
n leaf-3 ip neigh show vrf RED
n leaf-3 bridge fdb show dev vx10110
n leaf-3 ip nexthop show
n leaf-3 ip route get 198.51.100.2 vrf RED fibmatch
n leaf-3 sysctl net.ipv4.fib_multipath_hash_policy
n leaf-3 tc -s filter show dev vx50001 egress
n leaf-3 sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter
```

В A07 поле `seq_outer_sport` связывает номер пробы с внешним UDP-портом VXLAN. Сравните записи на leaf-3/eth1 и spine-1/eth3, затем на leaf-3/eth2 и spine-2/eth3. В контрольном опыте сравнивались policy 0, policy 1 без метки и policy 1 с правилом skbedit на vx50001. Все изменения применялись в netns маршрутизатора. [Контрольный опыт](../evidence/final/cache-study.json) · [Интерпретация результатов](measurements.md)

Для независимого захвата запустить на leaf-3 `n leaf-3 timeout 12 tcpdump -ni any -c 8 -vv udp port 4789`. Из другой консоли передать `sudo python3 lab.py ns srv-2 ping -c 5 10.10.20.13`. Проверять VNI 50001 и внешние адреса .13/.14. При захвате на `any` один пакет может наблюдаться на нескольких интерфейсах. Для подсчёта дублей используются пронумерованные кадры на физических NIC получателя.

**EVPN MH.** У обоих PE один ESI, у leaf-1 статус df. За MAC srv-1 на leaf-3 ожидается nhid, который раскрывается в группу из двух VTEP.

```bash
n srv-1 cat /proc/net/bonding/bond0
v leaf-1 'show evpn es detail' 'show zebra dplane providers'
v leaf-2 'show evpn es detail'
v leaf-3 'show bgp l2vpn evpn route type 1' 'show bgp l2vpn evpn route type 4'
v leaf-3 'show evpn mac vni 10110'
n leaf-3 bridge fdb show dev vx10110
n leaf-3 ip nexthop show
sudo python3 verify.py --only mh
```

LACP1 и LACP7 содержат исходные LACPDU в frame_hex, расшифрованные actor/partner и ID активного агрегатора. Для независимого чтения использовать `n srv-1 timeout 5 tcpdump -ni eth2 -vv ether proto 0x8809` и повторить для eth1 и srv-7. На общей стороне должны быть разные номера 1 и 2. После ручного повторного включения порта в состав bond проверить номера заново.

MH-A временно отфильтровывает Type-2 на выходе leaf-2 к RR. Если тест прерван извне, сверить running-config. Для остаточной ALIAS-TEST или несогласованного состояния выполнить чистое пересоздание saas26. Запуск второго проверяющего процесса во время этой процедуры недопустим.

Если MH04 не находит Type‑2, проверить `show evpn mac vni 10110` на обоих PE, флаги `I`, `P`, `X`, активность bond1 и FDB для 02:26:00:00:00:01. После простоя сначала сохранить вывод, затем воспроизвести на чистом запуске. Не добавлять FDB или ARP статически. Если Type‑2 и оба пути есть, но BUM приходит дважды, сверить провайдер и [ограничение FRR](design-decisions.md).

**Пара srv-7.** В SYNC должны присутствовать четыре /32. На обоих leaf MAC 02:26:00:00:00:07 должен изучаться через bond7. На secondary без heartbeat интерфейс eth3 блокируется.

```bash
n srv-7 cat /proc/net/bonding/bond0
v leaf-3 'show bgp vrf SYNC ipv4 unicast'
n leaf-4 ip route show table 1099
n leaf-4 bridge fdb show br vlan220
n leaf-3 ip neigh show dev vlan220
n leaf-3 tc -s filter show dev peer220 ingress
n leaf-4 tc -s filter show dev bond7 ingress
docker exec clab-saas26-leaf-4 tail -12 /tmp/peer-guard.log
```

**Управление и очереди.** Результат запроса из RED к ops должен быть `No route to host` или `Network is unreachable`. Обычный ICMP не проверяет правила UDP.

```bash
n ops ping -c 3 172.29.99.12
n leaf-2 ping -I OOB -c 3 172.29.99.254
n leaf-2 ip route show table 1090
n leaf-2 ip route get 172.29.99.254 vrf RED
sudo python3 verify.py --only qos
n srv-4 tc -s filter show dev eth1.110 egress
n srv-4 tc -s qdisc show dev eth1
n leaf-1 tc -s filter show dev eth1 parent 1:
n leaf-1 tc -s class show dev eth1
n leaf-1 tc -s qdisc show dev eth1
```

У 1:10 и 1:20 ожидаются rate 4mbit, ceil 20mbit и prio 0/2 после теста. Проверить borrowed и дельты drops. При аварийном завершении во второй серии вернуть параметры из корня проекта командой `sudo python3 -c "from lab import inspect_nodes; from qos import priorities; inspect_nodes(); priorities(False)"`. OOB5 и OOB4 поднимают временный TCP listener на свободном порту строго с SO_BINDTODEVICE=OOB и закрывают его после пробы. В JSON сохраняются адрес, результаты connect, ответ с ops до и после двух отрицательных попыток и lookup в обеих VRF.

## F04. Отзыв EVPN export и вывод порта srv-1 из bond

Для направления к srv-1 leaf-2 отзывает EVPN export в сторону обоих RR. Для исходящего трафика srv-1 администратор сервера выводит eth2 из bond0 перед изоляцией leaf-2. Процедуре нужен доступ к сетевому пространству сервера. GSHUT включается вместе с отзывом, его самостоятельный эффект не измерялся.

Исполняемая процедура [maintenance](../failures.py) запускается командой `sudo python3 verify.py --only maintenance`. В каждом из трёх циклов регистрируются последовательные UDP-номера по 16 потокам в каждую сторону между srv-1 и srv-2. Перед началом проверить оба LACP-порта и Type‑2 с группой nexthop. Leaf-2 выбран потому, что у него нет одиночных клиентов или border. Для других leaf процедура не обеспечивает сохранение всех услуг.

1. Включить `bgp graceful-shutdown` в `router bgp 65000` на leaf-2. В EVPN AF применить `route-map DRAIN deny 10` на исходящие объявления обоим RR. Приём маршрутов остаётся активным.
2. На leaf-3 убедиться, что для .12 исчезли A-D, а группа для MAC сервера содержит только .11. При отсутствии подтверждения процедуру прервать до отключения портов. Одного понижения local preference для этого недостаточно.
3. В пространстве **srv-1** выполнить `ip link set dev eth2 nomaster`. Проверить, что в bond0 остался только eth1, MII UP, actor и partner синхронизированы и выставили Collecting и Distributing. В течение одной секунды продолжать двунаправленные пробы. В JSON этот интервал обозначен `client_only`. При разборе захвата все его номера в каждом направлении должны пройти через eth1. При ошибке проверки состояния восстановить членство eth2 до продолжения.
4. Отключить eth3 на leaf-2, затем его eth1 и eth2. Проверить доступность 172.29.99.12 с ops. Доступ через консоль Docker остаётся независимым. При отключённых uplink дождаться выхода обеих EVPN-сессий из Established на leaf-2 и обоих RR. Проверить четыре записи overlay_down. Короткий обрыв может закончиться до истечения hold timer, тогда старые сессии ещё выглядят рабочими.
5. Вернуть оба uplink, дождаться всех сессий BGP и записи MAC srv-2 на vx10110 leaf-2. В overlay_return на обоих концах каждого соседства счётчик connectionsEstablished должен вырасти относительно overlay_initial. Минимум три секунды подряд требуются неизменное поколение сессий, MAC srv-2 и запись 00:00:00:00:00:00 к 10.255.0.13. С loopback leaf-2 проверить обратный путь до 10.255.0.13. Политика DRAIN пока остаётся.
6. Вернуть eth3 на leaf-2. На srv-1 вернуть eth2 в исходный bond командами `ip link set dev eth2 down`, `ip link set dev eth2 master bond0` и `ip link set dev eth2 up`. Дождаться синхронизации, collecting и distributing обоих портов сервера. Только затем снять DRAIN с обоих RR, отключить graceful shutdown и удалить временный route-map. Проверить восстановление A-D, двух VTEP и передачу по обоим портам. Единичное появление FDB ещё не подтверждает устойчивость сессий.
7. Сверить поля `loss`, `duplicates`, `phases` и номера пакетов в F04, F04-2 и F04-3. Сравнить tx_interval_ms и rx_interval_ms, drops, errors и wire_matches_app. Отдельно проверить передачу через оба порта после возврата. Ноль потерь между этой парой серверов не устанавливает гарантию при произвольной нагрузке.

При аварийных испытаниях F01–F03 и MC06–MC09 поля events, phases.start_ms и lost_tx_ms используют общую монотонную шкалу отдельного опыта. Netlink отмечается при чтении сообщения, LACP опрашивается с периодом около 20 мс. Поле witnesses содержит номера недоставленных пакетов, увиденных на каждой точке. Для F01 сверить rib_down, rib_return и rib_up на обоих leaf и spine-1. MC09 выключает перечисленные порты primary, его контейнер и OOB работают.

## Восстановление и остановка

При ошибке загрузки посмотреть `docker exec clab-saas26-leaf-1 tail -100 /tmp/frr.log` и `docker exec clab-saas26-leaf-1 vtysh -C -f /etc/frr/frr.conf`. Для зависшего испытания после остановки тестового процесса применить штатное восстановление. Автоматический тест сохраняет исходные флаги, перед внесением отказа проверяет состояние портов и наличие действующей политики обслуживания. Аварийная команда restore рассчитана только на штатную топологию со всеми портами UP. Она поднимает порты сценариев, возвращает srv-1/eth2 в bond0 и отменяет DRAIN. Если часть линий была административно выключена до испытания, восстановите их исходные состояния по журналу. Если узел исчез, конфигурация повреждена или состояние MAC не сходится, целиком пересоздать лабораторию. В каталоге `runs` сохраняются измерения. Принудительного удаления других контейнеров нет.

```bash
sudo python3 lab.py restore
sudo python3 lab.py status
sudo python3 verify.py --only base
# Удаление топологии saas26
sudo python3 lab.py down
```

## Проверка изоляции арендаторов

После запуска стенда выполните следующие команды с функцией `n`, определённой выше. Узлы srv-2 (RED) и srv-6 (BLUE) должны получить ответы от разных MAC для одного адреса 10.10.10.11. Узел outside доступен только из RED.

```bash
n srv-2 ping -c 3 10.10.10.11
n srv-6 ping -c 3 10.10.10.11
n srv-2 ip neigh show 10.10.10.11
n srv-6 ip neigh show 10.10.10.11
n srv-2 ping -c 3 198.51.100.2
n srv-6 ping -c 3 198.51.100.2
```

Сопоставьте результаты с B06/B07. Для проверки межсетевой маршрутизации в каждой VRF используйте B08/B09, для пути во внешний сегмент — B11. [Протокол испытаний](acceptance.md)
