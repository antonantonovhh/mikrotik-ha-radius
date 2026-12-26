# MikroTik HA RADIUS + OSPF Fleet Kit (Ansible · Web UI · Prometheus/Grafana · Zabbix)

[![CI Validation](https://github.com/antonantonovhh/mikrotik-ha-radius/actions/workflows/ci.yml/badge.svg)](https://github.com/antonantonovhh/mikrotik-ha-radius/actions/workflows/ci.yml)

> **Живой интерактивный стенд (HTTPS, без регистрации):** https://radius.167-17-188-208.sslip.io:8443/  
> **Живые метрики Prometheus:** https://radius.167-17-188-208.sslip.io:8443/metrics

![MikroTik HA RADIUS Web Admin Portal](docs/screenshots/portal_overview.png)

Production-ready инженерный комплект для **централизованной отказоустойчивой аутентификации (HA AAA)** администраторов распределённого парка из **100+ маршрутизаторов MikroTik** с безопасной пакетной раскаткой через **Ansible**, шаблонами **OSPF (RouterOS v6 / v7)**, **веб-интерфейсом управления учётками** и полным **мониторингом (Prometheus + Grafana + Alertmanager + Zabbix)**.

---

## Архитектура решения

```mermaid
flowchart LR
    Admin["Администратор (Winbox / SSH)"] -->|"1. Login"| MT["Флот 100+ MikroTik (RouterOS v6/v7)\nOSPF Area 0 · Loopback lo0 · Break-Glass"]
    MT -->|"2. UDP 1812 (Primary)"| R1["FreeRADIUS Primary\n10.255.0.10"]
    MT -.->|"3. Failover (timeout 2s)"| R2["FreeRADIUS Secondary\n10.255.0.11"]
    MT -.->|"4. Если оба узла DOWN"| BG["Local Break-Glass Admin\n(нулевой риск блокировки)"]
    R1 --> PG["PostgreSQL 16\n(radcheck / Mikrotik-Group / radpostauth)"]
    R2 --> PG
    Web["Web Admin Portal (Python :8090)\nУчётки · Флот NAS · .rsc генератор · radtest"] --> PG
    Prom["Prometheus + Alertmanager + Grafana\n/metrics + radius_exporter (:9812)"] --> R1
    Prom --> R2
    Prom --> Web
    Zbx["Zabbix 7.0 Template\n(UserParameter radtest)"] --> R1
    Zbx --> R2
    Ans["Ansible Rollout (serial: 10)\nPre-flight /export + Break-Glass + RADIUS + OSPF"] --> MT
```

---

## Что внутри

| Компонент | Назначение | Путь |
|---|---|---|
| **HA FreeRADIUS + PostgreSQL** | Primary + Secondary узлы FreeRADIUS с SQL-бэкендом, VSA `Mikrotik-Group` (`full` / `write` / `read`), `radacct` и `radpostauth` | `docker-compose.yml`, `freeradius/`, `db/schema.sql` |
| **Web Admin Portal (zero-dep Python)** | Веб-панель управления учётками (создание, роли, **мгновенный отзыв доступа**), реестр NAS, генератор `.rsc` конфигов **RADIUS + OSPF + Break-Glass (v6/v7)**, интерактивный симулятор **`radtest` / HA Failover** и экспорт `/metrics` | `web/server.py`, `web/radius_core.py`, `web/static/index.html` |
| **Ansible раскатка (100+ MikroTik)** | Деплой HA-кластера на Ubuntu (UFW, fail2ban, Docker log rotation) + **безопасная пакетная раскатка на MikroTik (`serial: 10`)**: pre-flight `/export` бэкап (Oxidized-ready) → Break-Glass админ → Primary/Secondary RADIUS → syslog → OSPF v6/v7 → пост-проверка | `ansible/playbooks/`, `ansible/roles/` |
| **Мониторинг и алертинг** | Prometheus + 5 боевых алертов (`RadiusPrimaryDown`, `RadiusClusterDown`, `RadiusAuthLatencyHigh`, `RadiusRejectSpike`, `RadiusFallbackUsed`), Alertmanager, дашборд Grafana, live `radtest` exporter (`:9812`) и готовый шаблон **Zabbix 7.0** | `monitoring/` |
| **Автотесты и CI** | `unittest` (PBKDF2, отзыв учётки, Failover Primary → Secondary → Break-Glass, генератор OSPF v6/v7, HTTP Bearer auth, `/metrics`) + `ansible --syntax-check` + `promtool` + `amtool` + `docker compose config` | `tests/test_portal.py`, `.github/workflows/ci.yml` |

---

## Ключевые инженерные решения безопасности и отказоустойчивости

1. **Невозможно «отрезать себя» от роутеров:** перед включением `/user aaa set use-radius=yes` Ansible гарантированно снимает `/export` бэкап и создаёт локальную аварийную **Break-Glass** учётку. При живом RADIUS она не мешает централизованному контролю, а при одновременном отказе обоих RADIUS-узлов срабатывает локальный fallback (и в мониторинге сразу срабатывает критический алерт `RadiusFallbackUsed`).
2. **Мгновенный отзыв доступа:** отключение учётной записи в веб-портале (1 клик) моментально переводит все попытки входа на любом из 100+ роутеров в `Access-Reject` с записью в `radpostauth` и `audit_log`.
3. **Разграничение прав по VSA:** роли выдаются централизованно через атрибут **`Mikrotik-Group`** (`full` / `write` / `read`).
4. **OSPF поверх management VPN (WireGuard/GRE):** шаблоны для RouterOS **v7** и **v6** настраивают `Loopback lo0` (стабильный `router-id`), `Area 0.0.0.0`, `type=ptp` на туннелях (без лишних выборов DR/BDR), `passive=yes` на клиентских интерфейсах и MD5-аутентификацию.
5. **Пилот перед массовой раскаткой:** `ansible-playbook` поддерживает запуск сначала на пилотной группе (`--limit mikrotik_pilot`, включая v6 и v7), а затем батчами по 10 устройств (`serial: 10`, `max_fail_percentage: 10`).

---

## Быстрый старт

### 1. Локальный запуск Web Admin Portal (без Docker и без установки пакетов — чистый Python 3.9+)
```bash
python3 web/server.py
# Открыть в браузере: http://localhost:8090
# Метрики Prometheus:  http://localhost:8090/metrics
```
Демо-учётки для интерактивного `radtest` в веб-панели:
- `anton.admin` / `NetOps!2026` (`Mikrotik-Group := full`)
- `elena.noc` / `Monitor#2026` (`Mikrotik-Group := read`)
- `former.contractor` / `OldPass#2025` (отозван → `Access-Reject`)
- `breakglass-ops` / `Emergency!MikroTik#2026` (локальный fallback при падении обоих узлов)

### 2. Полный стек в Docker Compose (PostgreSQL + 2× FreeRADIUS + Web UI + Prometheus + Grafana + Alertmanager)
```bash
cp .env.example .env
docker compose up -d --build
```

### 3. Ansible-деплой и безопасная раскатка на MikroTik
```bash
cd ansible
# 1. Развёртывание HA FreeRADIUS + Web Portal + мониторинга на серверах
ansible-playbook playbooks/deploy_radius_ha.yml

# 2. Проверка синтаксиса и пилот на 2 тестовых роутерах (v7 + v6)
ansible-playbook playbooks/rollout_mikrotik_fleet.yml --limit mikrotik_pilot --check
ansible-playbook playbooks/rollout_mikrotik_fleet.yml --limit mikrotik_pilot

# 3. Массовая раскатка батчами по 10 устройств на весь парк 100+ MikroTik
ansible-playbook playbooks/rollout_mikrotik_fleet.yml
```

### 4. Запуск автотестов
```bash
python3 -m unittest discover -s tests -v
```
