# Upstream PR taslağı (wazuh/wazuh)

- **Dal:** `adilhtepe:enhancement/suricata-eve-localfile-template` → `wazuh:main`
- **Durum:** fork'a gönderildi, PR ve issue **açılmadı**.
- **Commit:** `feat(agent): collect the Suricata EVE log by default`

## Neden bu kadar küçük

Wazuh 5'te dekoderler ve tespit kuralları `wazuh/wazuh` deposunda değil; CTI içeriği olarak
indexer'a gelir ve Suricata dekoderi (`decoder/suricata/0`) standart içerikte zaten var. Bu
yüzden bu depoya girebilecek Suricata katkısı ajan tarafıdır: Suricata çalışan bir makineye
ajan kurulduğunda `eve.json` dosyasının kendiliğinden toplanması (Snort için olan şablonun
karşılığı).

Bu depoya ait **olmayan** parçalar:

| Parça | Yeri |
|---|---|
| OpenWrt dekoderleri (`deploy/content/decoders/`) | Wazuh'un ruleset içeriği. Bu depoda `.github/ISSUE_TEMPLATE/rules-decoders_request.md` ile istenir; içerik deposu dışarıdan PR alıyor mu, doğrulanmadı. |
| `wazuh-netaudit-agent` | Bağımsız araç. Resmi ajan OpenWrt/musl için derlenmediğinden yazıldı. |
| Sensör ve router ayna betikleri | Dağıtım; `wazuh-docker` düzeninin üstüne eklenti. |

## PR açmadan önce

1. `wazuh/wazuh` üzerinde issue aç (şablon: `.github/ISSUE_TEMPLATE/default.md`).
2. Dalı issue numarasıyla yeniden adlandır: `enhancement/<issue>-suricata-eve-localfile-template`.
3. `CHANGELOG.md` → `## [v5.1.0]` → `### Agent` → `#### Added` tablosuna satırı ekle (CI bunu zorunlu tutar):

   ```
   | [#NNNNN](https://github.com/wazuh/wazuh/issues/NNNNN) | Added the Suricata EVE log (`/var/log/suricata/eve.json`) to the log files a fresh agent installation collects by default. |
   ```
4. PR'ı taslak olarak aç; açıklamayı aşağıdaki gövdeyle doldur.

Doğrulanmayanlar: CLA/DCO gereği (depoda yazılı bir kural bulunmadı), fork PR'larında CI'ın
tam çalışıp çalışmadığı.

## PR gövdesi

```markdown
## Description

A fresh agent installation writes a `<localfile>` block for each known log file that exists
on the host (`etc/templates/config/generic/localfile-logs`). Snort alerts are in that list;
the Suricata EVE log is not, although the standard ruleset has a `suricata` integration that
decodes it.

Closes #NNNNN

## Proposed Changes

- Added `suricata-logs.template`, so that `/var/log/suricata/eve.json` is collected with
  `log_format` `json` when the file exists at installation time.
- Documented it in the logcollector reference, with a pointer to the step that enables the
  `suricata` integration (it ships disabled, and its events are dropped until then).

### Results and Evidence

`WriteLogs add` on a host that has `/var/log/suricata/eve.json`:

    <localfile>
      <log_format>json</log_format>
      <location>/var/log/suricata/eve.json</location>
    </localfile>

With the `suricata` integration enabled, EVE records of Suricata 8.0.9 sent to a 5.0.0 manager
as logcollector events (queue `1`, location `/var/log/suricata/eve.json`) are indexed in
`wazuh-events-v5-security` with `wazuh.integration.name: suricata`. They were sent by a
third-party agent over the agent HTTPS API, not by `wazuh-agent`: collection by the agent's
own logcollector with this block is still to be shown here.

### Manual tests with their corresponding evidence

- Compilation without warnings on every supported platform: N/A (no compiled code changed)
- [x] Log syntax and correct language review
- Memory tests: N/A
- Decoder/Rule tests (Wazuh v4.x): N/A
- Engine (Wazuh v5.x and above): N/A
- Wazuh server API/Framework: N/A

### Artifacts Affected

- Agent packages and source installation on Linux/Unix: default `ossec.conf` of fresh
  installations on hosts where `/var/log/suricata/eve.json` exists.

### Configuration Changes

- No new options. Existing installations and upgrades are not changed.

### Tests Introduced

- `src/init/tests/test_write_logs.sh`: the block is written when the file exists, and the
  installer summary lists it. Run under sh, bash and dash (27/27).

## Review Checklist

- [ ] Code changes reviewed
- [ ] Relevant evidence provided
- [ ] Tests cover the new functionality
- [ ] Configuration changes documented
- [ ] Developer documentation reflects the changes
- [ ] Meets requirements and/or definition of done
- [ ] No unresolved dependencies with other issues
```
