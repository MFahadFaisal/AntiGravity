# CloakTrace-AI — Soru-Cevap Hazırlığı (25 Olası Öğretim Üyesi Sorusu)

> Bu 25 soru ve kısa dürüst Türkçe yanıt, `CloakTrace_AI_Sunum_TR.pptx` dosyasının **25. slaydının (Yedek 7/7) Konuşmacı Notları** bölümüne birebir gömülüdür.

---

### 1. Neden sadece 72 sayfa?

Ön kayıt kuralımız gereği 1.265 yeni Tranco alan adını yakalama başlamadan önce GitHub'da kilitledik ve sonrasında tek bir alan adı bile eklemedik. 1.193 site puanlama öncesi elenince havuz N = 72'de tükendi; yine de 11'den 3'e düşüş p = 0,0078 ile anlamlı çıktı.

### 2. Neden gerçek dünya recall (duyarlılık) sadece %53-54?

650 gerçek PhishTank URL'sindeki %53,7 -> %53,1 oranı yalnızca URL katmanı sınıflandırıcımıza aittir ve açık bir zayıflıktır. Projemiz yüksek gerçek dünya tespit oranını değil, ilk ziyarette kanıt yakalamayı ve kural kaynaklı yanlış pozitifleri azaltmayı kanıtlar.

### 3. Kendi labınızda %100 yakalama anlamlı mı?

Tek başına gerçek dünya doğruluğu olarak anlamlı değildir ve bunu açıkça belirtiyoruz. Anlamlı olan, aynı 6 gizleme duvarı karşısında HTTP tarayıcının %30,6'ya, başsız Chrome'un %72,2'ye düşerken masaüstü Chrome + MV3'ün %100 yakalamasıdır.

### 4. Bu çalışmanın yeniliği nedir?

Dört somut katkı: (1) Ziyaret #1'de MV3 + harici sabitlenmiş Ed25519 adli kanıt yakalama (20/20 vs 0/20), (2) Chrome --headless=new'in varsayılan User-Agent'ta HeadlessChrome sızdırdığının gösterimi (0/20), (3) kök-alan-adı normalize ön kayıtlı RDAP ablasyonu ve yeni site FPR maliyeti, (4) ön kayıtlı gerçek dünya yanlış pozitif denetimi ve ayrılmış kümede kural doğrulaması.

### 5. Etik konular nelerdir?

Tüm canlı web ölçümlerinde yalnızca pasif sayfa yüklemesi yaptık; hiçbir forma şifre veya veri girmedik, robots.txt kurallarına urllib.robotparser ile uyduk, siteleri yormadan tekil erişim yaptık ve gizleme deneylerini yalnızca yerel 127.0.0.1 sunucularında yürüttük.

### 6. Neden başsız Chrome'da User-Agent değiştirip geçmediniz?

User-Agent elle değiştirilebilir ancak oltalama kitleri başka tarayıcı izlerine ve tek kullanımlık biletlere de bakar. Bulgumuz varsayılan --headless=new'in hâlâ tespit edildiğini gösterir; gerçek tarayıcı içi eklenti ise hem iz hem de Ziyaret #1 sorununu birlikte çözer.

### 7. E3 v3.2'deki 0/12 yanlış pozitif neden yanıltıcıydı?

12 örnekte 0 hata, %95 Wilson güven aralığı [%0, %24,3] verir; yani gerçek oran %24'e kadar çıkabilir. Nitekim 155 gerçek giriş sayfasında (Set R1) gerçek oranın %9,7 olduğunu gördük.

### 8. Set R-v2 neden 62/72 kürasyonlu (seçilmiş) URL'den oluşuyor?

Kilitli 1.265 havuzun 598'i bilinen giriş URL'lerinden, 667'si kural tabanlı (/login) adaylardan oluşuyordu. Kural tabanlı adayların çoğu 404 veya şifresiz sayfa verdiği için 62/72 bilinen portallardan geldi; bu eğilimi açıkça raporluyoruz.

### 9. Wi-Fi kesintisinden sonra deneyi yeniden başlatmak ön kaydı bozmadı mı?

İlk denemedeki 31 sayfalık kısmi sonucu (v1 6/31, v2 1/31) DEVIATIONS.md dosyasında şeffaf biçimde kaydettik. Aday listesinde veya sınıflandırıcı kurallarında hiçbir değişiklik yapmadık; yalnızca ağ bekleme koruması ve robots.txt izinli HTTP 403 yönlendirmesi ekledik.

### 10. Neden dev kümesindeki 15/155 -> 1/155 (%0,65) sonucunu ana sonuç yapmadınız?

Çünkü 4 kuralı o 155 sayfaya bakarak tasarladık. Aynı kümede yeniden ölçmek aşırı uyumdur (overfitting); tek geçerli ana sonuç görülmemiş ayrılmış Set R-v2'deki 11/72 -> 3/72 (%4,2) sonucudur.

### 11. Neden Set R-v2 için "düşük FPR" demiyorsunuz?

3/72 (%4,2) oranının %95 Wilson üst sınırı hâlâ %11,6'dır. Bu nedenle "önemli ölçüde azaldı ama kesin oran hâlâ geniş aralıklı" ifadesini kullanıyoruz.

### 12. Harici SSO (external_form_action) kuralını neden v2'de düzeltmediniz?

Set R1'de hiç external_form_action yanlış pozitifi yoktu (sadece sentetik Set L'de 40/40 vardı). Güvenli bir SSO kimlik sağlayıcı doğrulaması ayrı bir tasarım ve yeni bir ön kayıtlı ayrılmış test kümesi gerektirir.

### 13. login.microsoftonline.com neden v2'de hâlâ yanlış pozitif verdi?

İspanyol bir üniversite girişi Microsoft'un resmi Entra ID adresine yönlendirdi; bu alan adı resmi Microsoft izin listesinde eksikti. Ayrılmış küme kirliliği olmaması için sonradan yamalamadık ve açıkça raporladık.

### 14. PhishTank'te kaybedilen 4 tespitten biri neden gerçek bir banka taklidiydi?

portel-stpmex.com adresi v1'de yalnızca hatalı ham alt-dize "x.com" kuralı yüzünden tesadüfen yakalanmıştı. Doğru çözüm bozuk alt-dize kuralını korumak değil, güçlü URL/DOM özellikleri geliştirmektir.

### 15. Canlı E2 oltalama sayfalarında "0 kayıp" diyebilir miyiz?

Hayır. 160 PhishTank adresinden yalnızca 8'i hâlâ erişilebilirdi (her iki sürüm 1/8 yakaladı). n = 8 hiçbir genelleme veya "0 kayıp" iddiası için yeterli değildir.

### 16. E2 v3 pilotu ile E2 v3.1 arasındaki fark nedir?

E2 v3'te (n=500) eğitim ve test oltalama yaşları çok farklıydı (484 gün vs 38 gün) ve URL yolları normalize edilmemişti. E2 v3.1'de (n=1.300) kök alan adı normalizasyonu, age_at_seen ve yaş denge kapısı ile bu karıştırıcılar temizlendi.

### 17. E2 v3.1 karıştırma kontrolünde kazanç tamamen sıfırlandı mı?

Hayır, dürüstçe söyleyelim: Model C'nin doğruluğu %85,77'den %81,92'ye düştü; Model A (%80,96) üzerindeki +4,8 puanlık kazanç yaklaşık +1 puana küçüldü. Bu, kazancın büyük bölümünün gerçek alan adı yaşından geldiğini gösterir.

### 18. RDAP yaşı neden yeni açılan meşru sitelere zarar veriyor?

Show HN meşru sitelerinin medyan yaşı 57-69 gün iken oltalama sitelerinin medyan yaşı 3-4 gündür; her iki grup da gençtir (Show HN'nin %77-79'u 1 yaş altı). Bu nedenle Model C'de yeni meşru sitelerde FPR %13,8'den %20,2'ye çıkar.

### 19. Model D neden Model B'yi geçemedi (Holm p = 0,734)?

780 eğitim örneğinde domain benzerliği üzerine RDAP eklemek yeni meşru yanlış pozitiflerini (%10,6 -> %23,4) artırdı ve istatistiksel olarak ayırt edilebilir ek kazanç üretmedi (MDE = 3,85 puan).

### 20. Neden Set R-v2'de 36 sayfa MV3, 36 sayfa CDP yedek yolundan geldi?

Değiştirilmemiş browser_agent/background.js (satır 146) yerel olmayan URL'lerde çevrimdışı skor >= 88 ise sunucuya POST atmadan erken döner. Üretim kodunu bozmadığımız için iki yolu şeffafça ayırdık; kalan 3 v2 hatasının tamamı MV3 yolundan geldi (3/36 vs 0/36).

### 21. Ed25519 imzası 404 sayfasında neden hâlâ geçerli çıktı?

Kriptografik imza yalnızca "yakalanan baytlar sonradan değiştirilmedi" kanıtını verir; kaçırılmış bir sayfayı geri getiremez. Bu yüzden zamanlama (Ziyaret #1) ile bütünlük (Ed25519) birlikte gereklidir.

### 22. Harici sabitlenmiş açık anahtar (strict=True) neyi engeller?

Bir saldırganın kanıt dosyasını değiştirip kendi ürettiği yeni bir anahtar çiftiyle yeniden imzalamasını ve sahte açık anahtarı klasörün içine koymasını engeller.

### 23. E3 v3.2'deki gecikme kullanıcıyı rahatsız eder mi?

Doğrudan gezintilerde (n=76) medyan gecikme 398,6 ms (p95 = 456,3 ms) ile yarım saniyenin altındadır. 10,45 saniyelik kuyruk yalnızca iki adımlı /launcher tıklama test düzeneğinden (n=20) kaynaklanır.

### 24. Makine öğrenmesi modellerini neden yeniden eğitmediniz?

Set R1 kök neden denetimi 15/15 gerçek dünya yanlış pozitifinin tamamının elle yazılmış kurallardan geldiğini gösterdi; modelleri sabit tutup yalnızca 4 kuralı izole kopyada değiştirmek temiz bir nedensel test sağladı.

### 25. Sonuçları başka bir bilgisayarda birebir doğrulayabilir miyiz?

Evet. Python 3.14.6, scikit-learn==1.9.0 ve numpy==2.4.6 sabitlendiğinde 4 dondurulmuş ZIP'teki 3.243 SHA-256 sağlaması, 68/68 pytest testi, örnek Ed25519 vakaları ve 455 + 72 kayıtlı HTML'nin çevrimdışı yeniden puanlaması 0 farkla doğrulanır.
