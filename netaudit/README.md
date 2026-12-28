# Wazuh 5 ağ denetimi kurulumu

> Bu dizin, kurulumun yapıldığı makinedeki çalışma dizininin kopyasıdır. Aşağıdaki yollar bu dizine göredir; `src/` ve `upstream-pr/` bu deponun kendisi ve PR dalıdır, `deploy/wazuh-docker/` yalnızca resmi `wazuh-docker` v5.0.0'dan farklı dosyaları içerir (bkz. `deploy/wazuh-docker/README.md`).

OpenWrt router'dan geçen trafiğin bir kopyası bu makineye akar, Suricata ile incelenir ve
Wazuh 5.0'a olay olarak düşer. Router'ın kendi günlükleri (SSH girişleri, DHCP kiraları,
Wi-Fi istemcileri, güvenlik duvarı retleri) de aynı Wazuh'a gider.

```
LAN / IoT cihazları
      │
┌─────┴───────────── OpenWrt router (192.168.2.1) ──────────────┐
│ br-lan, br-iot ──tc mirred──► netaudit0 (GRETAP) ─────────┐   │
│ logread -f ──► wazuh-netaudit-agent (agent 002) ───────┐  │   │
└────────────────────────────────────────────────────────┼──┼───┘
                                              HTTPS 1517 │  │ GRE
┌──────────────────── bu makine (192.168.2.100) ─────────┼──┼───┐
│ netaudit-sensor: netaudit0 ► Suricata ► eve.json       │  │   │
│                  └► wazuh-netaudit-agent (agent 001) ──┤◄─┘   │
│ netaudit-wazuh.manager  (fork'tan derlenen 5.0.0) ◄────┘      │
│ netaudit-wazuh.indexer  (olaylar, dekoderler, kurallar)       │
│ netaudit-wazuh.dashboard  https://192.168.2.100:5601          │
└───────────────────────────────────────────────────────────────┘
```

## Dizinler

| Yol | İçerik |
|---|---|
| `src/` | `adilhtepe/wazuh` fork'unun klonu (`origin`), `upstream` = `wazuh/wazuh`. `netaudit/5.0.0` dalı çalışan manager'ın derlendiği kaynak. |
| `upstream-pr/` | Upstream PR dalının çalışma ağacı (`enhancement/suricata-eve-localfile-template`, `main` tabanlı). |
| `deploy/wazuh-docker/` | Resmi `wazuh-docker` v5.0.0 tek düğüm düzeni; manager imajı yerel RPM'den derlenir. |
| `deploy/sensor/` | Suricata sensör imajı (GRETAP alıcısı + Suricata + ajan). |
| `deploy/content/` | Custom alan dekoderleri (OpenWrt dropbear, dnsmasq-dhcp, hostapd) ve `rules/` altında tespit kuralları. |
| `deploy/scripts/` | İndexer API sarmalayıcısı, entegrasyon açma, içerik yükleme, logtest. |
| `deploy/secrets/` | Kayıt parolası ve CA sertifikası kopyası (git'e konmaz). |
| `netaudit-agent/` | Go ile yazılmış ajan (Wazuh 5 HTTPS ajan API'si). |
| `openwrt/` | Router dosyaları ve `deploy.sh`. |
| `docs/upstream-pr.md` | Upstream PR taslağı ve katkı kontrol listesi. |

## Sunucu

```bash
cd deploy/wazuh-docker/single-node
docker compose -p netaudit -f docker-compose.yml -f ../../docker-compose.netaudit.yml up -d
```

- Dashboard: `https://192.168.2.100:5601`, kullanıcı `admin`, parola
  `deploy/wazuh-docker/single-node/config/credentials/indexer.env` içindeki
  `WAZUH_INDEXER_ADMIN_PASSWORD`.
- Manager imajını fork'tan yeniden derlemek: `deploy/scripts/build-manager-image.sh`.
- Standart içerikte kapalı gelen entegrasyonu açmak:
  `deploy/scripts/enable-integration.sh suricata iptables`.
- Custom dekoderleri veya kuralları değiştirdikten sonra:

  ```bash
  deploy/scripts/load-content.py draft          # taslağa yükle (engine doğrular)
  deploy/scripts/load-content.py promote draft  # test alanına al
  deploy/scripts/logtest-openwrt.sh test        # örnek satırlarla dene
  deploy/scripts/ruletest.py test               # kuralları örnek olaylarla dene
  deploy/scripts/load-content.py promote test   # canlıya (custom) al
  deploy/scripts/load-content.py detectors      # kural eklendi veya silindiyse dedektörleri güncelle
  ```

- Yanlış alarm veren IoC göstergelerini çıkarmak: alan adını
  `deploy/content/ioc-exclusions/url_domain.txt` dosyasına ekleyip
  `deploy/scripts/ioc-exclude.py` çalıştırın (`restore` geri yükler). Wazuh 5.0'da
  bunun desteklenen bir yolu yok; betik içerik indeksini doğrudan düzenler ve bir
  CTI güncellemesi göstergeyi geri getirebilir.
- Sensörde kapatılan Suricata kuralları: `deploy/sensor/disable.conf`.
- Zararsız tekrar eden uyarılar: kendi kurallarımızın istisnaları kuralın içinde
  (`filter_...`), standart kurallarınki `deploy/content/filters/` altındadır ve
  `deploy/scripts/load-content.py filters` ile yüklenir. Filtrenin elediği olay
  Wazuh'a hiç yazılmaz.

## Yapay zekâ asistanı (q4asm)

Arayüzdeki AI Assistant, aynı makinede çalışan q4asm modelini (127.0.0.1:8189) kullanabilir.
`netaudit-q4asm` konteyneri modele bir unix soketi üzerinden ulaşır ve dışarıya port açmaz.

```bash
cp deploy/q4asm/wazuh-q4asm.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now wazuh-q4asm.socket
```

Sonra compose'u yeniden çalıştırın ve AI Assistant > Settings > Add provider bölümüne girin:
tür OpenAI-compatible, adres `http://q4asm:8189/v1`, model `qwen4-35b-a3b`, anahtar boş.

- Wazuh her soruya binlerce token'lık araç tanımı ekler; işlemcide ilk yanıt dakikalar sürer,
  aynı konudaki sonraki sorular önbellekten yararlanır (`q4asm/bridge.py` bunu sağlar).
  Eklentinin 30 saniyelik sınırı bu yüzden compose dosyasında 15 dakikaya çıkarılmıştır.
- q4asm `-L` ile çalışıyorsa soruları ve Wazuh'tan gelen verileri diske yazar.
- `q4asm/bridge.py` değişince: `docker restart netaudit-q4asm`. Konteyner 1001 kullanıcısıyla çalışır.

## Merkezi ajan ayarı

Ajan gruplarının ortak ayarları `deploy/content/groups/<grup>/agent.conf` dosyalarındadır.
Manager değişikliği birkaç dakika içinde ajanlara dağıtır; `agent.conf`, ajanın kendi
`ossec.conf` dosyasından önceliklidir.

```bash
deploy/scripts/load-groups.sh check                     # doğrula, hiçbir şeyi değiştirme
deploy/scripts/load-groups.sh apply                     # doğrula ve etkinleştir
deploy/scripts/load-groups.sh assign 003 linux-servers  # ajanı gruba ekle
deploy/scripts/load-groups.sh status
```

- `default` (bütün Linux ajanları): İndirilenler klasörleri ve SSH anahtarları anlık izlenir.
- `linux-servers`: systemd, cron (kullanıcı crontab'ları dahil), sudo, SSH, nginx ve Docker ayarları ile
  `/usr/local/bin` anlık izlenir.
- Alarm kuralları `deploy/content/rules/netaudit-host.yml` dosyasındadır: `authorized_keys` değişikliği
  yüksek, systemd birimi veya cron görevi eklenmesi ya da değişmesi orta seviyede alarm üretir.
- Ayar değişince ajan yeniden taramaya başlar; anlık izleme tarama bitince (1-3 dakika) devreye girer.
- Dosya içeriği gönderilmez; yalnızca yol, özet (hash), sahip ve izin bilgisi gider.
- Router ve sensör ajanları bu projeye özeldir ve `agent.conf` okumaz.
- Arayüzden yapılan düzenlemeler bir sonraki `apply` ile silinir; kalıcı değişikliği bu dosyalarda yapın.

## Dünya haritası

`deploy/scripts/load-dashboard.py` Wazuh arayüzüne "Ağ dünya haritası" panosunu yükler
(menü > Dashboards): cihazların bağlandığı yerler, güvenlik bulguları ve ülke/şirket/cihaz tabloları.
Ev konumu varsayılan olarak Türkiye'nin ortasıdır; değiştirmek için `--home BOYLAM,ENLEM` verin.
Ülke sınırları panonun içindedir, harita için dışarıya istek gitmez.

## Aktif müdahale (active response)

`deploy/content/responses/router.yml` dokuz müdahale tanımlar. Her biri Wazuh'ta bir Active Response
kanalı ve bir monitör olur; kararı router'daki ajan uygular (`netaudit-agent/respond.go`).

```bash
deploy/scripts/load-responses.py preview 48   # son 48 saatte kaç kez tetiklenirdi
deploy/scripts/load-responses.py apply        # kanalları ve monitörleri yükle
deploy/scripts/load-responses.py status       # yüklü olanlar ve son 24 saatte tetiklenenler
deploy/scripts/load-responses.py remove       # hepsini kaldır
deploy/scripts/responsetest.py                # uçtan uca test (2-4 dakika)
ssh openwrt logread -e active-response        # router'ın kararları
```

- **Varsayılan deneme modudur:** router ne yapacağını yazar, hiçbir şeyi engellemez. Bir müdahaleyi
  açmak için adını `openwrt/files/etc/wazuh-netaudit/agent.json` içindeki `enforce` listesine ekleyip
  (ör. `"netaudit-malware-c2"`) `openwrt/deploy.sh` çalıştırın.
- Router şunları asla engellemez: özel ve Tailscale adresleri, manager, VPN veya sabit rota üzerinden
  gidilen adresler, `protect.txt` içindekiler. 15 dakikadan eski olaylar ve süresiz engeller reddedilir;
  saatte en çok 30 engel uygulanır.
- Engeller ayrı bir nftables tablosunda, çekirdeğin saydığı süreyle durur; ajan dursa da süresi
  dolunca kalkar. Görmek: `nft list table inet netaudit_ar`. Hepsini hemen kaldırmak:
  `nft delete table inet netaudit_ar`.
- `isolate-host` yalnızca router'dan geçen trafiği keser; aynı ağdaki cihazlar birbirine erişmeye devam eder.

## Router

```bash
openwrt/deploy.sh          # ssh host "openwrt"; tekrar çalıştırmak güvenlidir
```

Router'da yapılanlar:

- `kmod-gre` paketi kuruldu.
- `/etc/config/netaudit`, `/usr/sbin/netaudit-mirror`, `/etc/init.d/netaudit-mirror`,
  `/etc/hotplug.d/iface/90-netaudit-mirror`: `br-lan` ve `br-iot` üzerindeki her çerçeve
  `netaudit0` GRETAP tüneline kopyalanır. Diğer tc filtreleri (ör. `vbanhub`) çalışmaya devam eder.
- `/usr/bin/wazuh-netaudit-agent`, `/etc/init.d/wazuh-netaudit-agent`, `/etc/wazuh-netaudit/`:
  `logread -f` çıktısını RFC 3164 biçiminde manager'a yollar.
- `firewall.@zone[1]` (wan) için `log=1`, `log_limit=10/second`.
- `/lib/upgrade/keep.d/netaudit`: dosyalar sysupgrade'de korunur.

Geri almak:

```bash
ssh openwrt '/etc/init.d/netaudit-mirror stop; /etc/init.d/netaudit-mirror disable
/etc/init.d/wazuh-netaudit-agent stop; /etc/init.d/wazuh-netaudit-agent disable
uci delete firewall.@zone[1].log; uci delete firewall.@zone[1].log_limit; uci commit firewall; fw4 reload'
```

Durum: `ssh openwrt /usr/sbin/netaudit-mirror status`

## Sınırlar

- Yalnızca router'ın yönlendirdiği (ve router'ın kendisine giden/gelen) trafik aynalanır.
  Aynı ağdaki iki cihaz arasında switch veya Wi-Fi köprüsü üzerinden geçen trafik router
  CPU'suna uğramadığı için görülmez.
- Şifreli trafiğin içeriği görülmez; TLS SNI/JA3, DNS, akış kayıtları ve imza eşleşmeleri görülür.
- Ayna, LAN bağlantısındaki trafiği yaklaşık ikiye katlar; tam boy çerçeveler GRE başlığı
  yüzünden parçalanır.
- Wazuh 5'te dekoderler ve kurallar indexer'da yaşar (CTI içeriği). Custom dekoderler bu
  kurulumun indexer verisindedir; kaynağı `deploy/content/` altındadır.
