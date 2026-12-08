# Windows ve Ubuntu Deneyleri: Veri ve Kodlar

Bu klasörde, hocamın geri bildiriminden sonra yeniden yaptığım deneylerin kayıtları ve kodları var. Kayıtlar anonimleştirildi.

Soru şu: ARP önbelleği boşken (soğuk) ve doluyken (sıcak) ilk paketin gecikmesi ve başarısı nasıl değişiyor? Aynı bilgisayarda Windows 11 ve Ubuntu 24.04 ile ölçtüm. Ölçümlerin hepsi Wi-Fi üzerinde.

## Sonuçlar

| | Windows 11 | Ubuntu 24.04 |
|---|---|---|
| Deneme çifti | 1050 | 1050 |
| Soğuk / sıcak medyan gecikme | 4,43 / 1,57 ms | 4,08 / 1,45 ms |
| Çiftlerdeki medyan fark (%95 güven aralığı) | 2,66 ms (2,60–2,72) | 2,63 ms (2,62–2,65) |
| Soğuk denemede kayıp | 3 | 0 |
| ARP yanıtı beklenirken gönderilen 5 paketten ağa çıkan | Yalnızca sonuncusu (100 denemenin 99'unda) | Hepsi (100 denemenin 100'ünde) |

## Klasörler

| Klasör | İçerik |
|---|---|
| `data/wifi_sessions` | Windows oturumları: `.pcapng` kayıtları, deneme listeleri (`_trials.csv`), ortam bilgileri |
| `data/ubuntu_sessions` | Ubuntu oturumları: `.pcap` kayıtları, deneme listeleri, ortam bilgileri |
| `data/exp1_*` | 5 Aralık'taki ilk deney (ön çalışma) |
| `scripts` | Ölçüm ve analiz kodları |
| `results` | Analiz sonuçları. `trials_all.csv` içinde 5100 denemenin her biri bir satır |
| `figures/josat` | Yeni deneylerin grafikleri |
| `figures/belge` | Bildiri, sunum ve posterdeki grafikler |

Dosyalardaki oturum numaraları:

| Dosya | Oturum |
|---|---|
| `s4`, `s2`, `s3` | W1, W2, W3 (Windows, ana deney) |
| `s11`, `s12`, `s13` | U1, U2, U3 (Ubuntu, ana deney) |
| `q21`, `q22` | Kuyruk deneyi (Windows, Ubuntu) |
| `s1` | W0. Oturum sırasında yanlışlıkla ağ taraması çalıştığı için ana analizde yok |
| `exp1` (`S0`) | Ön çalışma |

## Analizi çalıştırmak

Python 3.12 ile denedim (numpy 2.5.5, pandas 3.1.2, matplotlib 3.11.2).

```powershell
python -m pip install numpy pandas matplotlib
python -X utf8 scripts\run_all.py
```

`run_all.py` şu kodları sırayla çalıştırır:

1. `build_dataset.py`: kayıtlarla deneme listelerini eşleştirir, `trials_all.csv` dosyasını yazar.
2. `paired_stats.py`: bütün istatistikleri hesaplar.
3. `queue_analysis.py`: kuyruk deneyini çözümler.
4. `session_info.py`: sinyal ve arka plan trafiği gibi oturum bilgilerini çıkarır.
5. `make_figures.py`: grafikleri çizer.

`make_doc_figures.py` ayrıca çalıştırılır; bildiri, sunum ve posterdeki grafikleri çizer. İlk deneylerin sonuçları (`results/exp2_per_ping.csv` ve `results/summary.json`) üst klasördeki `analyze.py` ile üretildi.

## Deneyi yeniden yapmak

**Windows:** Wireshark 4.6.10 ve Npcap 1.90 kullandım. PowerShell yönetici olarak açılmalı.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_wifi_sessions.ps1
powershell -ExecutionPolicy Bypass -File scripts\run_queue_test.ps1
```

**Ubuntu 24.04:** tcpdump 4.99.4 ve Python 3.12.3 kullandım.

```bash
sudo python3 scripts/ubuntu_olcum.py
```

Yakalama filtresi yok, bütün paketler kaydediliyor. Her çerçevenin yalnızca ilk 54 baytı alınıyor (`-s 54`). Başka bir bilgisayarda `build_dataset.py` içindeki `HOST_MAC` değeri değiştirilmeli.

## Deneme durum kodları

| Kod | Anlamı |
|---|---|
| `OK` | Başarılı |
| `NO_ARP_REPLY` | ARP yanıtı gelmedi |
| `NO_ICMP_REQUEST` | ARP yanıtı geldi ama ping ağa çıkmadı |
| `NO_ICMP_REPLY` | Ping gitti, yanıt gelmedi |
| `APP_TIMEOUT` | Yanıt geldi ama uygulama zaman aşımı bildirdi |

Başarısız denemeler silinmedi. Görülen kayıpların hepsi `NO_ICMP_REQUEST`.

## Gizlilik

MAC adreslerinin cihaza özgü kısmı, genel IP adresleri ve paket içerikleri `anonymize_sessions.py` ile değiştirildi. Anonim kayıtlar orijinalleriyle aynı sonuçları veriyor.
