# minisiem_lab
[notlar.txt](https://github.com/user-attachments/files/36063243/notlar.txt)
1. Deney – Ağ trafiğini inceleme
İlk olarak Wireshark programını açtık. Ağdaki veri alışverişini kaydettik ve 8.12.pcapng dosyasını oluşturduk. Daha sonra bu dosyanın içindeki paketleri inceledik. Hangi protokollerin kullanıldığına ve kaç tane paket olduğuna baktık. Toplam 5088 paket olduğunu gördük.
Kısaca: Ağda neler olup bittiğini izledik ve paketleri kaydettik.

2. Deney – Mini SIEM'i çalıştırma
Bu deneyde Python ile hazırlanan Mini SIEM programını çalıştırdık. Wireshark'tan elde ettiğimiz PCAP dosyasını programa verdik. Program paketleri okuyup analiz etti. Hangi IP adresinden kaç paket geldiğini gördük.
Kısaca: Kaydettiğimiz ağ trafiğini Mini SIEM'e incelettik.

3. Deney – IP adreslerini ve protokolleri inceleme
Bu deneyde ağda hangi IP adresinin daha fazla paket gönderdiğine baktık. En fazla paket gönderen IP adreslerini belirledik. Ayrıca QUIC, TCP, DNS ve ARP gibi protokolleri inceledik.
Kısaca: Kim ne kadar trafik göndermiş, hangi protokoller kullanılmış, bunlara baktık.

4. Deney – Alarmları Wireshark ile kontrol etme
Bu deneyde Mini SIEM'in oluşturduğu alarmları Wireshark üzerinden kontrol ettik. Bunun için arp, http, tcp, dns ve icmp gibi filtreler kullandık. Bu filtreler sayesinde aradığımız paketleri daha kolay bulduk. Amacımız oluşan alarmların gerçekten ağ trafiğinde karşılığı olup olmadığını görmekti.
Kısaca: Mini SIEM'in verdiği alarmları Wireshark'ta kontrol ettik.

5. Deney – Eşik değerlerini değiştirme
Bu deneyde Mini SIEM'in alarm oluşturma şeklini inceledik. Önce varsayılan eşik değerleriyle çalıştırdık. Daha sonra bütün eşikleri 3 yaptık ve tekrar çalıştırdık. Son olarak eşikleri 100 yaptık.Bizim yüksek eşik deneyimizde 5088 paket işlendi ve 5 alarm oluştu. Bu alarmların hepsi PLAINTEXT_HTTP türündeydi.Eşik değerini düşürürsek daha fazla alarm oluşabilir ama yanlış alarm riski de artar. Eşiği yükseltirsek bazı şüpheli durumları kaçırabiliriz.
Kısaca: Eşik değerlerini değiştirerek alarm sayısının nasıl etkilendiğini gördük.

6. Deney – SOC analisti vaka raporu
Bu deneyde Mini SIEM'in verdiği alarmlardan birini seçtik. Biz PLAINTEXT_HTTP alarmını seçtik. Alarmda M-SEARCH metodunun kullanıldığını gördük. Bunun ne anlama geldiğini ve normal bir ağ hareketi olup olamayacağını değerlendirdik.
Kısaca: Bir alarmı seçtik, ne anlama geldiğini araştırdık ve gerçekten tehlikeli olup olmadığını değerlendirdik.
 

DENEY 5 ÇIKTI TABLOSU
Deney	Paket sayısı	Alarm sayısı	Yorum
Varsayılan	5088	Henüz bilinmiyor	Varsayılan eşik değerleri kullanılarak analiz yapılmıştır.
Düşük eşik	5088	Henüz bilinmiyor	Eşikler 3 olarak ayarlanmıştır. Daha fazla alarm oluşması beklenir.
Yüksek eşik	5088	5	Eşikler 100 olarak ayarlanmıştır. Yalnızca 5 alarm oluşmuştur.

False Positive ve False Negative değerlendirmesi:
Eşik değerlerini düşürdüğümde sistem daha hassas çalışır ve daha fazla alarm oluşturabilir. Ancak normal ağ trafiği de şüpheli olarak algılanabileceği için False Positive (yanlış alarm) sayısı artabilir.
Eşik değerlerini yükselttiğimde ise sistem daha az alarm oluşturur. Bu durumda gerçek saldırıların tespit edilememesi ve False Negative (kaçırılan saldırı) sayısının artması mümkündür.
Gerçek saldırı etiketleri olmadığı için kesin False Positive ve False Negative oranlarını hesaplamak mümkün değildir.

Deney 6 – SOC Analisti Vaka Raporu
Bu deneyde Mini SIEM tarafından oluşturulan PLAINTEXT_HTTP alarmını incelemeyi seçtim.
Alan	Öğrenci bulgusu
Olay zamanı	1796723218.2126877
Kaynak/hedef IP	Kaynak: 172.16.107.11 / Hedef: Henüz belirlenmedi
Protokol ve OSI katmanı	HTTP – Uygulama katmanı (7. katman)
Alarm türü	PLAINTEXT_HTTP
Wireshark paket numarası	Henüz belirlenmedi
Gözlenen delil	M-SEARCH metoduyla şifrelenmemiş HTTP trafiği tespit edildi.
Alternatif normal açıklama	M-SEARCH, yerel ağdaki cihazları ve hizmetleri bulmak için kullanılan normal bir SSDP keşif isteği olabilir.
Risk değerlendirmesi	Şifrelenmemiş iletişim nedeniyle bazı bilgilerin ağ üzerinden okunabilmesi riski bulunmaktadır. Ancak bu durum tek başına saldırı olduğunu göstermez.
Önerilen müdahale	Trafik Wireshark üzerinden incelenmeli, kaynağı kontrol edilmeli ve gerekli olmadığı durumlarda bu tür iletişim sınırlandırılmalıdır.

<img width="1600" height="899" alt="Ekran görüntüsü 2026-12-08 125845" src="https://github.com/user-attachments/assets/1ef33676-f4be-4d2b-89cb-4be8ad3f54f3" />
<img width="1600" height="822" alt="Ekran görüntüsü 2026-12-08 130259" src="https://github.com/user-attachments/assets/d124aca6-13e2-4886-b726-c61cf89994d6" />
<img width="1600" height="899" alt="Ekran görüntüsü 2026-12-08 131122" src="https://github.com/user-attachments/assets/e6f686a6-1d3c-4871-a6bb-b89e2c3b4aec" />
<img width="1600" height="899" alt="Ekran görüntüsü 2026-12-08 131129" src="https://github.com/user-attachments/assets/769535af-27bf-4bad-9b13-c02ba145dc6f" />
<img width="1599" height="760" alt="Ekran görüntüsü 2026-12-08 131930" src="https://github.com/user-attachments/assets/8d1f2c5f-c0c1-4e25-95c4-84452bbfb505" />
<img width="1600" height="899" alt="Ekran görüntüsü 2026-12-08 132403" src="https://github.com/user-attachments/assets/8b14b5d9-5056-49d6-93dd-3e5c54567ea0" />
<img width="1600" height="427" alt="WhatsApp Image 2026-12-08 at 18 28 23" src="https://github.com/user-attachments/assets/2f802d66-50dc-492b-9a17-ebf63ed31781" />
<img width="1082" height="468" alt="WhatsApp Image 2026-12-08 at 18 28 42" src="https://github.com/user-attachments/assets/bc62640e-9c2d-4d17-a24f-e5e28076e284" />
<img width="1600" height="840" alt="Ekran görüntüsü 2026-12-08 132441" src="https://github.com/user-attachments/assets/fddd3234-4790-48c0-b868-fea8e73ba077" />
<img width="1600" height="849" alt="Ekran görüntüsü 2026-12-08 132613" src="https://github.com/user-attachments/assets/56abc203-2b3b-4dc2-96e8-804241d8b2e0" />
<img width="1600" height="849" alt="Ekran görüntüsü 2026-12-08 132613" src="https://github.com/user-attachments/assets/ccb4391f-0448-46f0-8a4c-d576c60eb817" />
<img width="1600" height="847" alt="Ekran görüntüsü 2026-12-08 132624" src="https://github.com/user-attachments/assets/4508e3ae-6bf2-47f0-973d-a3a27c48743d" />
<img width="1600" height="361" alt="Ekran görüntüsü 2026-12-08 132647" src="https://github.com/user-attachments/assets/d6ee6959-79e4-49c5-b27a-c3223101cc86" />
<img width="1388" height="410" alt="Ekran görüntüsü 2026-12-08 135054" src="https://github.com/user-attachments/assets/65951ec9-9220-4e38-9319-a071919d1dfa" />
<img width="1600" height="862" alt="Ekran görüntüsü 2026-12-08 135211" src="https://github.com/user-attachments/assets/953a29a9-ec00-446b-bc2b-95e867f619d6" />
<img width="1599" height="815" alt="Ekran görüntüsü 2026-12-08 135258" src="https://github.com/user-attachments/assets/dbfc3a70-649b-4abb-a992-c5618dced6a8" />
