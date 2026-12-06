# Ethernet Çerçeve Yapısı ve MAC Adresleme Mekanizmasının Analizi

Veri Haberleşmesi ve Bilgisayar Ağları dersi final projesi.

Amal Antar Mohamed Maghawry (2422120004@iesu.edu.tr)

İstanbul Esenyurt Üniversitesi, Mühendislik ve Mimarlık Fakültesi, Bilgisayar Mühendisliği Bölümü

## Proje hakkında

Bu konu kapsamında şu soruyu araştırdım: ARP önbelleği boşken bir hosta gönderilen ilk paket ne kadar gecikiyor ve bu gecikmenin ne kadarı ARP'den kaynaklanıyor? Bunun yanında çerçeve boyutunun verime etkisine ve ev ağımda hangi tür çerçevelerin dolaştığına da baktım. Ayrıntılar `bildiri.pdf` dosyasında.

Ölçümleri kendi ev ağımda yaptım (dizüstü bilgisayar ve Zyxel modem). Trafiği bir PowerShell betiğiyle ürettim, Wireshark'ın komut satırı aracı TShark ile kaydettim ve kayıtları Python ile analiz ettim. Dört deney var:

1. ARP önbelleği boş ve dolu: `arp -d` ile modemin kaydını silip ping attım, 300 ms sonra bir ping daha attım. Bunu 100 kez tekrarladım.
2. Çerçeve boyutu: 16 ile 1472 bayt arasında 9 farklı boyutta ping attım, her boyut için 30 tekrar.
3. Wi-Fi arayüzünde 5 dakika boyunca bütün trafiği kaydettim.
4. Aynı sürede kablolu arayüzü de dinledim.

Başta ölçümleri kabloyla yapmayı planlamıştım ama modem kablolu portlarda ARP ve DHCP isteklerine yanıt vermedi. Bu yüzden ölçümleri Wi-Fi üzerinden yaptım, kablolu arayüzü sadece dinleme için kullandım.

## Sonuçlar

- ARP önbelleği boşken ilk paketin gecikmesi (medyan) 3,80 ms, doluyken 1,47 ms. Boş önbellekteki gecikmenin yaklaşık %64'ü ARP istek ve yanıtından geliyor.
- Çerçeve büyüdükçe gidiş-dönüş süresi çok az artıyor (1,45 ms'den 1,72 ms'ye), verim ise %19'dan %95,7'ye çıkıyor.
- Wi-Fi'da kaydedilen 11.613 çerçevenin hepsi Ethernet II. Kablolu tarafta 39 tane IEEE 802.3/LLC çerçevesi gördüm.

## Dosyalar

| Dosya | Açıklama |
|---|---|
| `bildiri.pdf` | Bildiri |
| `sunum.pptx` | Sunum |
| `poster.pdf` | Poster |
| `run_experiments.ps1` | Ölçümleri yapan PowerShell betiği |
| `analyze.py` | Kayıtları analiz edip tabloları ve grafikleri üreten kod |
| `make_topology.py` | Topoloji şeklini çizen kod |
| `anonymize.py` | Kayıtları paylaşmadan önce anonimleştirmek için kullandığım kod |
| `exp1_arp.pcapng` ... `exp4_ethernet_passive.pcapng` | Dört deneyin Wireshark kayıtları |
| `exp1_trials.csv`, `exp2_trials.csv` | Ölçüm sırasında kaydedilen ham değerler |
| `exp1_per_trial.csv`, `exp2_per_ping.csv`, `exp2_by_size.csv`, `summary.json` | Analiz sonuçları |
| `fig0_topology.png` ... `fig7_size_hist.png` | Grafikler |
| `environment.txt`, `run_log.txt` | Deney ortamı bilgileri ve çalışma kaydı |

## Çalıştırmak için

Wireshark (Npcap ile birlikte), Python 3 ve `pandas`, `numpy`, `matplotlib` kütüphaneleri gerekiyor. Ölçüm betiği `arp -d` kullandığı için PowerShell yönetici olarak açılmalı. Komutlar bu klasörün içinde çalıştırılır:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_experiments.ps1 -Iface Wi-Fi -Target 192.168.1.1
python make_topology.py
python analyze.py
```

Arayüz adı veya modem adresi farklıysa `-Iface` ve `-Target` ile değiştirilebilir. `analyze.py` dosyasının başındaki IP ve MAC adreslerinin de kendi ağa göre düzenlenmesi gerekiyor. Ölçüm betiği bu klasördeki kayıtların üzerine yazar.

## Gizlilik

Kayıtları ev ağımda aldığım için içlerinde evdeki cihazların MAC adresleri, IP adresleri ve o sırada bağlanılan sitelerin adları vardı. Depo herkese açık olduğu için bunları paylaşmadan önce `anonymize.py` ile anonimleştirdim:

- MAC adreslerinin üreticiyi gösteren ilk 3 baytı aynı kaldı, cihaza özgü son 3 baytı değiştirildi.
- Genel IPv4 ve IPv6 adresleri örnek adreslerle (203.0.113.x ve 2001:db8::) değiştirildi. Yerel 192.168.1.x adresleri aynı kaldı.
- DNS, HTTP, TLS gibi protokollerin içeriği silindi.
- `environment.txt` dosyasında Wi-Fi ağının adı gizlendi, topoloji şeklinde de modemin MAC adresinin son kısmı gösterilmedi.

Çerçeve boyutları, zaman damgaları ve başlıklar değişmediği için bildirideki bütün sonuçlar bu kayıtlardan aynen elde ediliyor. Sadece içerik silindiği için Wireshark bazı paketleri "Malformed" olarak gösteriyor ve `analyze.py` yeniden çalıştırıldığında `summary.json` içindeki protokol dağılımı farklı çıkıyor. Orijinal kayıtlar bende duruyor, gerekirse ayrıca paylaşabilirim.
