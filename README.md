# Ethernet Çerçeve Yapısı ve MAC Adresleme Mekanizmasının Analizi

Veri Haberleşmesi ve Bilgisayar Ağları dersi final projesi.

Amal Antar Mohamed Maghawry (2422120004@iesu.edu.tr)

İstanbul Esenyurt Üniversitesi, Mühendislik ve Mimarlık Fakültesi, Bilgisayar Mühendisliği Bölümü

## Proje hakkında

Bir bilgisayar, yerel ağdaki bir cihaza paket göndermeden önce onun MAC adresini ARP ile öğrenir. Bu projede şu soruyu araştırdım: ARP önbelleği boşken ilk paket ne kadar gecikiyor ve bu sırada kaybolabilir mi? Aynı deneyi Windows 11 ve Ubuntu 24.04 ile yaptım. Ayrıca çerçeve boyutunun etkisine ve ev ağımda hangi çerçevelerin görüldüğüne baktım. Ayrıntılar `bildiri.pdf` dosyasında.

Ölçümlerin hepsini kendi ev ağımda, dizüstü bilgisayarım ile Zyxel modem arasında yaptım. Başta kabloyla ölçmeyi planlamıştım ama modem kabloda ARP ve DHCP isteklerine yanıt vermedi. Bu yüzden ölçümler Wi-Fi üzerinde ve sonuçlar kablolu ağlar için geçerli sayılmamalı.

## Sonuçlar

| | Windows 11 | Ubuntu 24.04 |
|---|---|---|
| Deneme çifti (önbellek boş ve dolu) | 1050 | 1050 |
| Önbellek doluyken gecikme (medyan) | 1,57 ms | 1,45 ms |
| Önbellek boşken gecikme (medyan) | 4,43 ms | 4,08 ms |
| Çiftlerdeki fark (medyan) | 2,66 ms | 2,63 ms |
| Önbellek boşken kaybolan ping | 3 | 0 |
| ARP yanıtı beklenirken gönderilen 5 paketten ağa çıkan | Yalnızca sonuncusu (99/100 deneme) | Hepsi (100/100 deneme) |

- Önbellek boşken gecikmenin yaklaşık üçte ikisi ARP isteği ve yanıtından geliyor.
- Çerçeve 58 bayttan 1514 bayta çıkınca gidiş-dönüş süresi çok az artıyor (1,45 ms'den 1,72 ms'ye).
- Wi-Fi'da 5 dakikada kaydedilen 11.613 çerçevenin hepsi Ethernet II. %85'i 127 bayt veya daha küçük.

## Dosyalar

| Dosya | Açıklama |
|---|---|
| `bildiri.pdf` | Bildiri |
| `sunum.pptx` | Sunum |
| `poster.pdf` | Poster |
| `windows-ubuntu-deneyleri` | Yeni deneyler: Windows ve Ubuntu kayıtları, kodlar, sonuçlar ve grafikler. Klasörün kendi README dosyası var. |

Geri kalan dosyalar 5 Aralık'ta yaptığım ilk deneylere ait:

| Dosya | Açıklama |
|---|---|
| `exp1_arp.pcapng` | İlk ARP deneyi (100 çift, yalnızca Windows). Bildiride ön çalışma olarak geçiyor. |
| `exp2_size.pcapng` | Çerçeve boyutu deneyi (9 boyut × 30 ping) |
| `exp3_passive.pcapng` | Wi-Fi'da 5 dakikalık pasif kayıt |
| `exp4_ethernet_passive.pcapng` | Kablolu kartta 5 dakikalık pasif kayıt |
| `exp1_trials.csv`, `exp2_trials.csv` | Ölçüm sırasında kaydedilen ham değerler |
| `exp1_per_trial.csv`, `exp2_per_ping.csv`, `exp2_by_size.csv`, `summary.json` | Analiz sonuçları |
| `run_experiments.ps1` | Ölçümleri yapan PowerShell betiği |
| `analyze.py` | Kayıtları analiz edip tabloları ve grafikleri üreten kod |
| `make_topology.py` | Deney ortamı şeklini çizen kod |
| `anonymize.py` | Kayıtları anonimleştirmek için kullandığım kod |
| `fig0_topology.png` | Deney ortamı şekli |
| `fig1_cold_vs_warm.png` ... `fig7_size_hist.png` | İlk deneylerin grafikleri |
| `environment.txt`, `run_log.txt` | İlk deneylerin ortam bilgileri ve çalışma kaydı |

İlk deneylerin dosyalarına bakarken:

- `summary.json` içindeki Mann–Whitney testinin yerine yeni deneylerde eşleştirilmiş testler (Wilcoxon, McNemar) kullandım. Geçerli sonuçlar `windows-ubuntu-deneyleri/results` klasöründe.
- Kablolu bağlantı çalışmadığı için `exp4` kaydı Wi-Fi kaydıyla karşılaştırılmamalı (`fig6_dst_class.png` ikisini yan yana gösteriyor).
- Çerçeve verimi (`fig5_efficiency.png`) ölçüm değil, kablolu Ethernet için kuramsal hesap.

## Çalıştırmak için

Yeni deneylerin nasıl çalıştırılacağı `windows-ubuntu-deneyleri/README.md` dosyasında.

İlk deneyler için Wireshark (Npcap ile birlikte), Python 3 ve `pandas`, `numpy`, `matplotlib` kütüphaneleri gerekiyor. Ölçüm betiği `arp -d` kullandığı için PowerShell yönetici olarak açılmalı. Komutlar bu klasörün içinde çalıştırılır:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_experiments.ps1 -Iface Wi-Fi -Target 192.168.1.1
python analyze.py
```

Arayüz adı veya modem adresi farklıysa `-Iface` ve `-Target` ile değiştirilebilir. `analyze.py` dosyasının başındaki IP ve MAC adreslerinin de kendi ağa göre düzenlenmesi gerekiyor. Ölçüm betiği bu klasördeki kayıtların üzerine yazar.

## Gizlilik

Kayıtları ev ağımda aldığım için paylaşmadan önce anonimleştirdim:

- MAC adreslerinin üreticiyi gösteren ilk 3 baytı aynı kaldı, cihaza özgü son 3 baytı değiştirildi.
- Genel IPv4 ve IPv6 adresleri örnek adreslerle (203.0.113.x ve 2001:db8::) değiştirildi. Yerel 192.168.1.x adresleri aynı kaldı.
- DNS, HTTP, TLS gibi protokollerin içeriği silindi.
- Wi-Fi ağının adı gizlendi.

Çerçeve boyutları, zaman damgaları ve başlıklar değişmediği için bildirideki sonuçlar bu kayıtlardan aynen elde ediliyor. Sadece içerik silindiği için Wireshark bazı paketleri "Malformed" olarak gösteriyor ve `analyze.py` yeniden çalıştırıldığında `summary.json` içindeki protokol dağılımı farklı çıkıyor. Orijinal kayıtlar bende duruyor, gerekirse ayrıca paylaşabilirim.
