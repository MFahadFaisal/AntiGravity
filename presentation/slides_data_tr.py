"""
All 18 Main Slides (<= 35 words each, one message per slide) + 7 Backup Slides (25 slides total)
in 100% Turkish for CloakTrace-AI academic defense presentation.
Every number comes strictly from the four frozen bundles on disk and paper/main.tex.
"""

from __future__ import annotations
from typing import Any, Dict, List


QA_25_TURKISH = """SORU-CEVAP HAZIRLIĞI — EN OLASI 25 ÖĞRETİM ÜYESİ SORUSU VE KISA DÜRÜST YANITLAR

1. Neden sadece 72 sayfa?
Ön kayıt kuralımız gereği 1.265 yeni Tranco alan adını yakalama başlamadan önce GitHub'da kilitledik ve sonrasında tek bir alan adı bile eklemedik. 1.193 site puanlama öncesi elenince havuz N = 72'de tükendi; yine de 11'den 3'e düşüş p = 0,0078 ile anlamlı çıktı.

2. Neden gerçek dünya recall (duyarlılık) sadece %53-54?
650 gerçek PhishTank URL'sindeki %53,7 -> %53,1 oranı yalnızca URL katmanı sınıflandırıcımıza aittir ve açık bir zayıflıktır. Projemiz yüksek gerçek dünya tespit oranını değil, ilk ziyarette kanıt yakalamayı ve kural kaynaklı yanlış pozitifleri azaltmayı kanıtlar.

3. Kendi labınızda %100 yakalama anlamlı mı?
Tek başına gerçek dünya doğruluğu olarak anlamlı değildir ve bunu açıkça belirtiyoruz. Anlamlı olan, aynı 6 gizleme duvarı karşısında HTTP tarayıcının %30,6'ya, başsız Chrome'un %72,2'ye düşerken masaüstü Chrome + MV3'ün %100 yakalamasıdır.

4. Bu çalışmanın yeniliği nedir?
Dört somut katkı: (1) Ziyaret #1'de MV3 + harici sabitlenmiş Ed25519 adli kanıt yakalama (20/20 vs 0/20), (2) Chrome --headless=new'in varsayılan User-Agent'ta HeadlessChrome sızdırdığının gösterimi (0/20), (3) kök-alan-adı normalize ön kayıtlı RDAP ablasyonu ve yeni site FPR maliyeti, (4) ön kayıtlı gerçek dünya yanlış pozitif denetimi ve ayrılmış kümede kural doğrulaması.

5. Etik konular nelerdir?
Tüm canlı web ölçümlerinde yalnızca pasif sayfa yüklemesi yaptık; hiçbir forma şifre veya veri girmedik, robots.txt kurallarına urllib.robotparser ile uyduk, siteleri yormadan tekil erişim yaptık ve gizleme deneylerini yalnızca yerel 127.0.0.1 sunucularında yürüttük.

6. Neden başsız Chrome'da User-Agent değiştirip geçmediniz?
User-Agent elle değiştirilebilir ancak oltalama kitleri başka tarayıcı izlerine ve tek kullanımlık biletlere de bakar. Bulgumuz varsayılan --headless=new'in hâlâ tespit edildiğini gösterir; gerçek tarayıcı içi eklenti ise hem iz hem de Ziyaret #1 sorununu birlikte çözer.

7. E3 v3.2'deki 0/12 yanlış pozitif neden yanıltıcıydı?
12 örnekte 0 hata, %95 Wilson güven aralığı [%0, %24,3] verir; yani gerçek oran %24'e kadar çıkabilir. Nitekim 155 gerçek giriş sayfasında (Set R1) gerçek oranın %9,7 olduğunu gördük.

8. Set R-v2 neden 62/72 kürasyonlu (seçilmiş) URL'den oluşuyor?
Kilitli 1.265 havuzun 598'i bilinen giriş URL'lerinden, 667'si kural tabanlı (/login) adaylardan oluşuyordu. Kural tabanlı adayların çoğu 404 veya şifresiz sayfa verdiği için 62/72 bilinen portallardan geldi; bu eğilimi açıkça raporluyoruz.

9. Wi-Fi kesintisinden sonra deneyi yeniden başlatmak ön kaydı bozmadı mı?
İlk denemedeki 31 sayfalık kısmi sonucu (v1 6/31, v2 1/31) DEVIATIONS.md dosyasında şeffaf biçimde kaydettik. Aday listesinde veya sınıflandırıcı kurallarında hiçbir değişiklik yapmadık; yalnızca ağ bekleme koruması ve robots.txt izinli HTTP 403 yönlendirmesi ekledik.

10. Neden dev kümesindeki 15/155 -> 1/155 (%0,65) sonucunu ana sonuç yapmadınız?
Çünkü 4 kuralı o 155 sayfaya bakarak tasarladık. Aynı kümede yeniden ölçmek aşırı uyumdur (overfitting); tek geçerli ana sonuç görülmemiş ayrılmış Set R-v2'deki 11/72 -> 3/72 (%4,2) sonucudur.

11. Neden Set R-v2 için "düşük FPR" demiyorsunuz?
3/72 (%4,2) oranının %95 Wilson üst sınırı hâlâ %11,6'dır. Bu nedenle "önemli ölçüde azaldı ama kesin oran hâlâ geniş aralıklı" ifadesini kullanıyoruz.

12. Harici SSO (external_form_action) kuralını neden v2'de düzeltmediniz?
Set R1'de hiç external_form_action yanlış pozitifi yoktu (sadece sentetik Set L'de 40/40 vardı). Güvenli bir SSO kimlik sağlayıcı doğrulaması ayrı bir tasarım ve yeni bir ön kayıtlı ayrılmış test kümesi gerektirir.

13. login.microsoftonline.com neden v2'de hâlâ yanlış pozitif verdi?
İspanyol bir üniversite girişi Microsoft'un resmi Entra ID adresine yönlendirdi; bu alan adı resmi Microsoft izin listesinde eksikti. Ayrılmış küme kirliliği olmaması için sonradan yamalamadık ve açıkça raporladık.

14. PhishTank'te kaybedilen 4 tespitten biri neden gerçek bir banka taklidiydi?
portel-stpmex.com adresi v1'de yalnızca hatalı ham alt-dize "x.com" kuralı yüzünden tesadüfen yakalanmıştı. Doğru çözüm bozuk alt-dize kuralını korumak değil, güçlü URL/DOM özellikleri geliştirmektir.

15. Canlı E2 oltalama sayfalarında "0 kayıp" diyebilir miyiz?
Hayır. 160 PhishTank adresinden yalnızca 8'i hâlâ erişilebilirdi (her iki sürüm 1/8 yakaladı). n = 8 hiçbir genelleme veya "0 kayıp" iddiası için yeterli değildir.

16. E2 v3 pilotu ile E2 v3.1 arasındaki fark nedir?
E2 v3'te (n=500) eğitim ve test oltalama yaşları çok farklıydı (484 gün vs 38 gün) ve URL yolları normalize edilmemişti. E2 v3.1'de (n=1.300) kök alan adı normalizasyonu, age_at_seen ve yaş denge kapısı ile bu karıştırıcılar temizlendi.

17. E2 v3.1 karıştırma kontrolünde kazanç tamamen sıfırlandı mı?
Hayır, dürüstçe söyleyelim: Model C'nin doğruluğu %85,77'den %81,92'ye düştü; Model A (%80,96) üzerindeki +4,8 puanlık kazanç yaklaşık +1 puana küçüldü. Bu, kazancın büyük bölümünün gerçek alan adı yaşından geldiğini gösterir.

18. RDAP yaşı neden yeni açılan meşru sitelere zarar veriyor?
Show HN meşru sitelerinin medyan yaşı 57-69 gün iken oltalama sitelerinin medyan yaşı 3-4 gündür; her iki grup da gençtir (Show HN'nin %77-79'u 1 yaş altı). Bu nedenle Model C'de yeni meşru sitelerde FPR %13,8'den %20,2'ye çıkar.

19. Model D neden Model B'yi geçemedi (Holm p = 0,734)?
780 eğitim örneğinde domain benzerliği üzerine RDAP eklemek yeni meşru yanlış pozitiflerini (%10,6 -> %23,4) artırdı ve istatistiksel olarak ayırt edilebilir ek kazanç üretmedi (MDE = 3,85 puan).

20. Neden Set R-v2'de 36 sayfa MV3, 36 sayfa CDP yedek yolundan geldi?
Değiştirilmemiş browser_agent/background.js (satır 146) yerel olmayan URL'lerde çevrimdışı skor >= 88 ise sunucuya POST atmadan erken döner. Üretim kodunu bozmadığımız için iki yolu şeffafça ayırdık; kalan 3 v2 hatasının tamamı MV3 yolundan geldi (3/36 vs 0/36).

21. Ed25519 imzası 404 sayfasında neden hâlâ geçerli çıktı?
Kriptografik imza yalnızca "yakalanan baytlar sonradan değiştirilmedi" kanıtını verir; kaçırılmış bir sayfayı geri getiremez. Bu yüzden zamanlama (Ziyaret #1) ile bütünlük (Ed25519) birlikte gereklidir.

22. Harici sabitlenmiş açık anahtar (strict=True) neyi engeller?
Bir saldırganın kanıt dosyasını değiştirip kendi ürettiği yeni bir anahtar çiftiyle yeniden imzalamasını ve sahte açık anahtarı klasörün içine koymasını engeller.

23. E3 v3.2'deki gecikme kullanıcıyı rahatsız eder mi?
Doğrudan gezintilerde (n=76) medyan gecikme 398,6 ms (p95 = 456,3 ms) ile yarım saniyenin altındadır. 10,45 saniyelik kuyruk yalnızca iki adımlı /launcher tıklama test düzeneğinden (n=20) kaynaklanır.

24. Makine öğrenmesi modellerini neden yeniden eğitmediniz?
Set R1 kök neden denetimi 15/15 gerçek dünya yanlış pozitifinin tamamının elle yazılmış kurallardan geldiğini gösterdi; modelleri sabit tutup yalnızca 4 kuralı izole kopyada değiştirmek temiz bir nedensel test sağladı.

25. Sonuçları başka bir bilgisayarda birebir doğrulayabilir miyiz?
Evet. Python 3.14.6, scikit-learn==1.9.0 ve numpy==2.4.6 sabitlendiğinde 4 dondurulmuş ZIP'teki 3.243 SHA-256 sağlaması, 68/68 pytest testi, örnek Ed25519 vakaları ve 455 + 72 kayıtlı HTML'nin çevrimdışı yeniden puanlaması 0 farkla doğrulanır."""


def get_slides_tr() -> List[Dict[str, Any]]:
    return [
        # ---------------- SLIDE 1: TITLE (<=35 words) ----------------
        {
            "num": 1,
            "kind": "title",
            "title": "CloakTrace-AI",
            "subtitle": "İlk Ziyarette Adli Kanıt Yakalama ve\nOltalama Kurallarının Ön Kayıtlı Denetimi",
            "meta": [
                "Öğrenci: [Ad Soyad]  |  Ders: [Ders Adı]",
                "Öğretim Üyesi: [Unvan Ad Soyad]  |  Tarih: [GG.AA.YYYY]",
            ],
            "notes": (
                "Süre: ~30 saniye. "
                "Merhaba hocam, bugün sizlere CloakTrace-AI projemi sunacağım. Bu çalışma, kimlik avı yani oltalama "
                "saldırılarında adli kanıtın nasıl kaybolduğunu, bunu ilk ziyaret anında gerçek masaüstü tarayıcı "
                "içinden nasıl yakalayabileceğimizi ve kendi tespit kurallarımızı dört ön kayıtlı veya kontrollü "
                "deneyle nasıl dürüstçe denetlediğimizi ele alıyor. Sunum boyunca hem kanıtladığımız somut bulguları "
                "hem de açık kalan sınırlılıklarımızı şeffaf biçimde paylaşacağım. Sunum yaklaşık on yedi dakika "
                "sürecek, ardından tüm sorularınızı yanıtlamaktan mutluluk duyarım. "
                "Sorulursa: Tüm sayısal veriler dört dondurulmuş, SHA-256 doğrulamalı arşiv paketine dayanır."
            ),
        },

        # ---------------- SLIDE 2: PROBLEM IN ONE PICTURE (<=35 words) ----------------
        {
            "num": 2,
            "kind": "figure_slide",
            "title": "Sorun: Oltalama Siteleri Tarayıcılardan Saklanır",
            "takeaway": "Gizleme (cloaking) ve tek kullanımlık bağlantılar kanıtı ilk ziyarette yok eder.",
            "image": "presentation/charts/tr_fig_cloaking_problem.png",
            "bullets": [
                "Botlara 404/yem sayfa, kurbanlara şifre tuzağı gösterilir.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Temel problemimizi tek bir resimde özetleyeyim. Günümüzde oltalama kitleri sıradan kopya sayfalar "
                "değildir; içlerinde gizleme yani cloaking mekanizmaları bulunur. Bir güvenlik tarayıcısı şüpheli "
                "bağlantıyı sonradan incelediğinde, sunucu gelen isteğin bot olduğunu fark eder ve zararsız bir sayfa "
                "ya da 404 hatası döner. Oysa gerçek kullanıcı aynı bağlantıya ilk kez tıkladığında sahte banka giriş "
                "ekranını görür, şifresini kaptırır ve tek kullanımlık bilet yanar. Sonuçta hem saldırı kaçar hem de "
                "siteyi kapattırmak için gereken adli kanıt yok olur. "
                "Sorulursa: Gizleme; User-Agent, Referer, JavaScript, Fetch-Metadata ve tek kullanımlık bilet "
                "denetimleriyle yapılır."
            ),
        },

        # ---------------- SLIDE 3: WHY SCANNERS FAIL (<=35 words) ----------------
        {
            "num": 3,
            "kind": "cards_3",
            "title": "Mevcut Tarayıcılar Neden Başarısız?",
            "takeaway": "Botlar JS çalıştırmaz; başsız Chrome kimliğini sızdırır.",
            "cards": [
                ("HTTP Bot", "Hızlı (6,1 ms); JS yok, bot başlığı yollar."),
                ("Başsız Chrome", "JS var; 'HeadlessChrome' UA sızdırır."),
                ("Gerçek Chrome", "Doğal DOM, ilk ziyaret kanıtı."),
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Peki mevcut güvenlik tarayıcıları bu gizleme karşısında neden zorlanıyor? Üç yaklaşımı karşılaştıralım. "
                "Birincisi klasik HTTP tarayıcı botlar: sayfa başına yaklaşık altı milisaniye ile çok hızlıdırlar "
                "ancak JavaScript çalıştırmazlar, bu yüzden dinamik eklenen şifre kutularını hiç göremezler. "
                "İkincisi sunucuda çalıştırılan başsız Chrome, yani headless mode: JavaScript çalıştırır ama deneyimizde "
                "gördük ki güncel --headless=new kipi bile varsayılan User-Agent başlığında 'HeadlessChrome' ifadesini "
                "göndermeye devam ediyor. Üçüncüsü ise bizim yaklaşımımız: yakalamayı doğrudan kullanıcının gerçek "
                "masaüstü tarayıcısının içine taşımak. "
                "Sorulursa: Gerçek dünya meşru giriş sayfalarında bile HTTP tarayıcı 155 sayfanın yalnızca 87'sinde "
                "şifre alanını görebilmiştir."
            ),
        },

        # ---------------- SLIDE 4: RESEARCH QUESTIONS (<=35 words) ----------------
        {
            "num": 4,
            "kind": "numbered_4",
            "title": "Dört Araştırma Sorusu",
            "takeaway": "Her soru dondurulmuş deneyle sınandı.",
            "items": [
                ("AS1 (E3)", "Gerçek tarayıcı gizlemeyi aşar mı?"),
                ("AS2 (E2)", "RDAP yaşı tespiti artırır mı?"),
                ("AS3 (v3.3)", "Gerçek girişlerde FPR nedir?"),
                ("AS4 (v2)", "4 düzeltme genellenir mi?"),
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Çalışmamızı dört net araştırma sorusu üzerine kurduk ve her biri için ayrı, dondurulmuş bir deney "
                "paketi oluşturduk. Birinci soru, kontrollü gizleme laboratuvarında masaüstü tarayıcı, başsız tarayıcı "
                "ve HTTP botunun kanıt yakalama başarımını ölçüyor. İkinci soru, RDAP ile alınan gerçek alan adı yaşının "
                "URL sınıflandırmasına gerçek katkısını ve yeni açılan meşru sitelerdeki maliyetini inceliyor. Üçüncü "
                "soru, mevcut üretim sınıflandırıcımızın gerçek dünya meşru giriş sayfalarında ne sıklıkta yanlış alarm "
                "verdiğini denetliyor. Dördüncü soru ise yalnızca dört kural düzeltmesinin daha önce hiç görülmemiş yeni "
                "gerçek sitelerde işe yarayıp yaramadığını test ediyor. "
                "Sorulursa: E2 v3.1 dahili SHA-256 özetiyle, E3 v3.3 ve E3 v2 ise GitHub'da veri toplamadan önce kilitlenmiştir."
            ),
        },

        # ---------------- SLIDE 5: OUR IDEA (<=35 words) ----------------
        {
            "num": 5,
            "kind": "two_col_highlight",
            "title": "Fikrimiz: İlk Ziyarette Yakala ve Mühürle",
            "takeaway": "Ziyaret #1 ve Ed25519 birlikte şarttır.",
            "left_title": "1. Ziyaret #1",
            "left_bullets": [
                "Masaüstü Chrome + MV3.",
                "Canlı DOM + PNG.",
                "Bağlantı yanmadan yakalar.",
            ],
            "right_title": "2. Mühürleme",
            "right_bullets": [
                "SHA-256 özeti.",
                "Yerel Ed25519 anahtar.",
                "Harici açık anahtar.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Tasarım fikrimiz iki ayağa dayanır. Birinci ayak zamanlama: kanıtı sonradan botla aramak yerine, "
                "gerçek masaüstü Chrome sayfayı yüklediği anda DOM ağacını ve ekran görüntüsünü yakalıyoruz; böylece "
                "bağlantı yansa bile kanıt korunur. İkinci ayak bütünlük: her dosyayı SHA-256 ile özetliyoruz. Kasa "
                "asla dağıtılmayan yerel bir toplayıcı Ed25519 anahtarıyla imzalar; inceleme arşivlerindeki örnek "
                "vakalar gizli yarısı imha edilen tek kullanımlık bir anahtarla mühürlenmiştir ve doğrulama yalnızca "
                "harici sabitlenmiş açık anahtarla yapılır. "
                "Sorulursa: Yalnızca imza yetmez; Ziyaret #2 botu da 404 sayfasını geçerli imzalayabilir."
            ),
        },

        # ---------------- SLIDE 6: ARCHITECTURE (<=35 words) ----------------
        {
            "num": 6,
            "kind": "figure_slide",
            "title": "CloakTrace-AI Sistem Mimarisi",
            "takeaway": "Tarayıcı Eklentisi -> Yerel Analiz Motoru -> Ed25519 Mühürlü Kanıt.",
            "image": "presentation/charts/tr_fig_architecture.png",
            "bullets": [
                "Yerel 127.0.0.1 işleme; doğrudan yakalama medyan 398,6 ms.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Üç aşamalı mimarimize bakalım. Solda, gerçek masaüstü Chrome içindeki değiştirilmemiş Manifest V3 "
                "eklentimiz 250 ms sonra canlı DOM'u ve ekran görüntüsünü yerel sunucuya yollar. Ortadaki yerel analiz "
                "motoru 30 özellikli URL Rastgele Orman, TF-IDF Lojistik Regresyon, adli kurallar ve RDAP yaşını "
                "birleştirir. Sağdaki Ed25519 Kanıt Kasası asla dağıtılmayan yerel toplayıcı anahtarıyla imzalar; "
                "inceleme arşivlerindeki örnek vakalar gizli yarısı imha edilen tek kullanımlık anahtarla mühürlenmiş "
                "olup yalnızca harici sabitlenmiş açık anahtarla doğrulanır (medyan 398,6 ms). "
                "Sorulursa: Harici URL'lerde çevrimdışı skor >=88 ise background.js erken döner; MV3/CDP ayrıldı."
            ),
        },

        # ---------------- SLIDE 7: TECHNOLOGIES (<=35 words) ----------------
        {
            "num": 7,
            "kind": "tech_rows",
            "title": "Dört Temel Teknoloji",
            "takeaway": "Her araç tek bir görevi çözer.",
            "rows": [
                ("Manifest V3", "Chrome eklentisi: canlı DOM + PNG."),
                ("SHA-256", "Dosya özeti: tek bayt değişimi yakalar."),
                ("Ed25519", "Harici anahtarla sayısal imza."),
                ("RDAP", "JSON sorgusu: alan adı yaşı."),
            ],
            "notes": (
                "Süre: ~45 saniye. "
                "Teknik ayrıntıya boğulmadan dört temel teknolojiyi tek cümleyle özetleyeyim. Manifest V3, Chrome'un "
                "güncel eklenti mimarisidir; canlı DOM'u ve gerçek ekran görüntüsünü almamızı sağlar. SHA-256 dosya "
                "parmak izidir; tek bir bayt değişse bile özet tamamen değişir. Ed25519 sayısal imza, özet dosyasının "
                "kurcalanmasını engeller; doğrulama harici sabitlenmiş açık anahtarla yapılır. RDAP ise alan adlarının "
                "tescil tarihini standart JSON olarak sorgulayan modern protokoldür. "
                "Sorulursa: SHA-256 ve Ed25519 veriyi şifrelemez; bütünlük ve kaynak doğruluğu sağlar."
            ),
        },

        # ---------------- SLIDE 8: METHOD (<=35 words) ----------------
        {
            "num": 8,
            "kind": "cards_4_grid",
            "title": "Yöntem ve İstatistiksel Disiplin",
            "takeaway": "Aşırı uyumu önleyen dört güvence.",
            "cards": [
                ("Ön Kayıt", "1.265 aday önceden kilitlendi."),
                ("Wilson %95 GA", "0/12 = [%0, %24,3]."),
                ("McNemar", "8'e 0 -> p=0,0078."),
                ("Holm & Karıştırma", "Çoklu test + 20x."),
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Kendi test verimize aşırı uyumu önlemek için dört istatistiksel güvence kullandık. Birincisi ön kayıt: "
                "E2 v3.1'de dahili SHA-256 özetiyle, E3 v3.3 ve v2'de ise GitHub'da veri toplamadan önce planı ve "
                "adayları kilitledik. İkincisi Wilson %95 güven aralığı: 12 sayfada 0 hata görmek sıfır hata demek "
                "değildir; üst sınır %24,3'tür. Üçüncüsü eşleştirilmiş kesin McNemar testi: 8 düzeltme ve 0 gerileme "
                "p = 0,0078 verir. Dördüncüsü ise Holm düzeltmesi ve 20 tekrarlı karıştırma kontrolüdür. "
                "Sorulursa: Küçük p değerlerini asla 0.0 diye yuvarlamadık; bilimsel gösterimle raporladık."
            ),
        },

        # ---------------- SLIDE 9: EXP 1 (<=35 words) ----------------
        {
            "num": 9,
            "kind": "figure_slide",
            "title": "Deney 1 (E3 v3.2): Gizleme Altında Yük Yakalama",
            "takeaway": "Masaüstü Chrome %100, başsız Chrome %72,2, HTTP tarayıcı %30,6 yakaladı.",
            "image": "presentation/charts/tr_fig_e3_capture.png",
            "bullets": [
                "İki izole 127.0.0.1 sunucusu, 96 ziyaret (72 oltalama); p = 1,78e-15.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Birinci deneyimiz E3 v3.2'de iki izole 127.0.0.1 sunucusunda altı gizleme türü artı gizlemesiz "
                "sayfalardan 96 dengeli gözlem topladık (72 oltalama, 24 meşru). Grafikte %95 Wilson aralıklarıyla "
                "fark açık: HTTP tarayıcı %30,6 (22/72), başsız Chrome --headless=new %72,2 (52/72), gerçek masaüstü "
                "Chrome + MV3 ise %100 (72/72) yakaladı (McNemar p = 1,78e-15). Bu yerel laboratuvar kıyaslamasıdır, "
                "gerçek dünya tespit oranı değildir. "
                "Sorulursa: 96 gözlemde Chrome-önce 48, tarayıcı-önce 48 olarak sıra dengelenmiştir."
            ),
        },

        # ---------------- SLIDE 10: EXP 1b (<=35 words) ----------------
        {
            "num": 10,
            "kind": "figure_slide",
            "title": "Deney 1b: Başsız Sızıntı ve Tek Kullanımlık Kanıt",
            "takeaway": "Başsız Chrome UA sızdırır (0/20); tek kullanımlık URL'de Ziyaret #1 şarttır (20/20 vs 0/20).",
            "image": "presentation/charts/tr_fig_e3_headless_ephemeral.png",
            "bullets": [
                "Ziyaret #2 tarayıcısı 404 yemini imzalar (p = 1,91e-06).",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "E3 v3.2'nin iki çarpıcı bulgusu: Sol grafikte --headless=new JavaScript, Referer ve başlık duvarlarını "
                "geçiyor ama varsayılan User-Agent başlığında hâlâ 'HeadlessChrome' gönderdiği için ua_cloak ve "
                "multi_cloak'ta 0/20 yakalayabiliyor. Sağda 20 tek kullanımlık oltalama bağlantısı var: ilk ziyarette "
                "Chrome MV3 20/20 gerçek kanıtı kurtarırken, tekrar tarama 0/20 yakalıyor (p = 1,91e-06) ve 404 "
                "sayfasını geçerli imzalıyor; doğru zamanlama olmadan imza tek başına yetmez. "
                "Sorulursa: Bu 20 vakalık test yalnızca adli kanıt korunmasını ölçer."
            ),
        },

        # ---------------- SLIDE 11: EXP 2 (<=35 words) ----------------
        {
            "num": 11,
            "kind": "figure_slide",
            "title": "Deney 2 (E2 v3.1): Canlı RDAP Alan Adı Yaşı",
            "takeaway": "RDAP doğruluğu %80,96 -> %85,77 artırır; yeni meşru sitelerde FPR %13,8 -> %20,2 olur.",
            "image": "presentation/charts/tr_fig_e2_rdap.png",
            "bullets": [
                "1.300 alan adı (520 test); karıştırmada kazanç ~+1 puana küçülür (p=0,0127).",
            ],
            "notes": (
                "Süre: ~1,25 dakika. "
                "İkinci deneyimiz E2 v3.1, 1.300 gerçek alan adında canlı RDAP yaşını ölçen dört modelli ablasyondur "
                "(18 Kasım zamansal ayrım, kök alan adı). Model C doğruluğu %80,96'dan %85,77'ye çıkardı (Holm "
                "p = 0,0291). Yaşları 20 kez karıştırdığımızda doğruluk %81,92'ye düşüyor; yani +4,8 puanlık kazanç "
                "yaklaşık +1 puana küçülerek kazancın çoğunun gerçek yaştan geldiğini doğruluyor. Ancak yeni meşru "
                "sitelerde yanlış pozitif %13,8'den %20,2'ye fırlıyor. "
                "Sorulursa: Benzerlik üzerine RDAP eklemek (D vs B) anlamlı kazanç vermedi (p = 0,734)."
            ),
        },

        # ---------------- SLIDE 12: EXP 3 (<=35 words) ----------------
        {
            "num": 12,
            "kind": "figure_slide",
            "title": "Deney 3 (E3 v3.3): Gerçek Dünya Yanlış Pozitif Denetimi",
            "takeaway": "Labdaki 0/12 yanıltıcıydı; 155 gerçek girişte oran %9,7 [%6,0–%15,4] çıktı.",
            "image": "presentation/charts/tr_fig_benign_r1_vs_0of12.png",
            "bullets": [
                "Sentetik Set L (240 test, ayrı): %20,8 — 40/40 harici SSO alarmı.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Labdaki 0/12 sonucunun güven aralığı %24,3'e uzandığı için üretim sınıflandırıcısına dokunmadan "
                "GitHub'da ön kayıtlı bir gerçek dünya denetimi yaptık. 599 Tranco adayından pasif olarak 155 gerçek "
                "giriş sayfası yakaladık: 15/155, yani %9,7 yanlış pozitif (%6,0–%15,4). HTTP tarayıcı ise 68 şifre "
                "formunu göremediği için %25,8 hata verdi. Ayrı tutulan 240 sentetik Set L sayfasında harici SSO "
                "kullanan 40/40 sayfa alarm verdi. "
                "Sorulursa: Sentetik Set L ile gerçek Set R1 kesinlikle birleştirilmedi; ayrı raporlandı."
            ),
        },

        # ---------------- SLIDE 13: ROOT CAUSES (<=35 words) ----------------
        {
            "num": 13,
            "kind": "cards_3",
            "title": "Kök Nedenler (Set R1: 15/15 Kural)",
            "takeaway": "ML değil, elle yazılmış kurallar hata verdi.",
            "cards": [
                ("Marka-Başlık (7)", "OAuth / e-Devlet düğmeleri (Wise)."),
                ("Alt-Dize (4)", "'x.com' -> idefix.com, proxmox.com."),
                ("Aciliyet & Host (4)", "'acil' -> 'facility'; render.com."),
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Set R1'deki 15 yanlış alarmı tek tek incelediğimizde çok öğretici bir tablo ortaya çıktı: makine "
                "öğrenmesi modellerimiz tek başına hiçbir gerçek siteyi yanlış işaretlememişti; 15 hatanın tamamı "
                "elle yazılmış kural hatalarından geliyordu. Yedi site, sayfasında 'Sign in with Google' veya 'e-Devlet "
                "ile giriş' düğmesi bulunduğu için marka taklidi sanıldı. Dört sitede ham alt-dize araması yüzünden "
                "'x.com' ifadesi idefix.com ve proxmox.com'un içinde eşleşti! Dört sitede ise Türkçe 'acil' kelimesi "
                "İngilizce 'facility' kelimesinin ortasında yakalandı. Bu net teşhis, dördüncü deneyimize zemin hazırladı. "
                "Sorulursa: Modelleri yeniden eğitmememizin tam nedeni, 15/15 hatanın kural katmanında olmasıydı."
            ),
        },

        # ---------------- SLIDE 14: EXP 4 (<=35 words) ----------------
        {
            "num": 14,
            "kind": "figure_slide",
            "title": "Deney 4 (E3 v2): Ayrılmış Kümede 4 Kural Düzeltmesi",
            "takeaway": "Görülmemiş 72 gerçek girişte FPR %15,3 -> %4,2 düştü (p = 0,0078, 0 gerileme).",
            "image": "presentation/charts/tr_fig_heldout_v2.png",
            "bullets": [
                "Kalan 3 hata: 2 harici SSO + microsoftonline.com izin listesi.",
            ],
            "notes": (
                "Süre: ~1,25 dakika. "
                "Dördüncü deneyde ML modellerine dokunmadan yalnızca dört kuralı izole kopyada düzelttik: OAuth "
                "düğmeleri, kelime/parça sınırları ve render.com. Geliştirme kümesindeki 15/155'ten 1/155'e düşüşü "
                "ana sonuç saymıyoruz. Bunun yerine GitHub'da kilitli 1.265 yeni Tranco alan adından oluşan ayrılmış "
                "Set R-v2'de tek seferlik test yaptık: havuz N = 72'de tükendi ve yanlış pozitifler 11/72 (%15,3)'ten "
                "3/72 (%4,2)'ye düştü (8 düzeltme, 0 gerileme, McNemar p = 0,0078). Üst sınır %11,6 olduğu için "
                "'düşük' değil 'belirgin azalma' diyoruz. "
                "Sorulursa: 72 HTML çevrimdışı yeniden puanlandı ve 0 fark verdi."
            ),
        },

        # ---------------- SLIDE 15: HONEST LIMITATIONS (<=35 words) ----------------
        {
            "num": 15,
            "kind": "bullets_clean",
            "title": "Dürüst Sınırlılıklar",
            "takeaway": "Verinin desteklemediği hiçbir iddiayı savunmuyoruz.",
            "bullets": [
                "PhishTank URL recall ~%53–54 (canlı E2 n=8).",
                "Küçük ayrılmış örneklem (N=72, 62 kürasyonlu).",
                "Harici SSO kuralı açık (40/40 lab, 2/3 ayrılmış).",
                "Yerel lab: coğrafi IP ve CAPTCHA yok.",
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Beş önemli sınırımızı açıkça paylaşıyorum. En büyük zayıflığımız gerçek dünya oltalama yakalama "
                "oranıdır: 650 PhishTank URL'sinde URL katmanı duyarlılığı %53,7'den %53,1'e indi (4 kayıp) ve canlı "
                "8 sayfa hiçbir '0 kayıp' iddiası için yeterli değil. İkincisi, kilitli havuz 72 sayfada tükendi ve "
                "62/72 sayfa kürasyonlu girişlerden geldi. Üçüncüsü, harici SSO kuralı hâlâ açık. Dördüncüsü, yerel "
                "lab coğrafi IP ve CAPTCHA kapsamaz. Beşincisi, Wi-Fi kesintisi sonrası düzenek düzeltmeleri "
                "DEVIATIONS.md'de şeffafça belgelendi. "
                "Sorulursa: İmzalı ZIP'ler makine adı içerdiğinden çift-kör incelemede kabul sonrası paylaşılır."
            ),
        },

        # ---------------- SLIDE 16: MAIN CONTRIBUTIONS (<=35 words) ----------------
        {
            "num": 16,
            "kind": "cards_3",
            "title": "Üç Temel Katkı",
            "takeaway": "İlk ziyaret, RDAP bedeli, ayrılmış test.",
            "cards": [
                ("1. Ziyaret #1", "%100 vs %30,6; geçici 20/20; UA sızıntısı."),
                ("2. RDAP Bedeli", "+4,8 puan (p=0,029); yeni FPR %20,2."),
                ("3. Ayrılmış Test", "4 düzeltme: %15,3->%4,2 (p=0,0078)."),
            ],
            "notes": (
                "Süre: ~1 dakika. "
                "Özetle bu çalışmadan üç sağlam, doğrulanmış katkı çıkarıyoruz. Birincisi: adli kanıtı Ziyaret #1'de "
                "gerçek masaüstü tarayıcı içinden yakalayıp Ed25519 ile mühürlemek, hem gizleme hem de tek kullanımlık "
                "bağlantı kaybını çözüyor; ayrıca güncel --headless=new'in bile varsayılan olarak HeadlessChrome "
                "sızdırdığını somut verilerle gösterdik. İkincisi: karıştırıcılar temizlendiğinde canlı RDAP alan adı "
                "yaşı sözcüksel modeli anlamlı biçimde güçlendiriyor ama yeni açılan meşru sitelerde belirgin bir yanlış "
                "pozitif bedeli ödetiyor. Üçüncüsü: gerçek dünya pasif denetimi küçük laboratuvarların gizlediği kural "
                "hatalarını ortaya çıkardı ve dört kural düzeltmesi ayrılmış gerçek kümede sıfır gerilemeyle genellendi. "
                "Sorulursa: Tüm dört arşiv 3.243 SHA-256 sağlaması ve 68/68 pytest testiyle çevrimdışı doğrulanabilir."
            ),
        },

        # ---------------- SLIDE 17: FUTURE WORK (<=35 words) ----------------
        {
            "num": 17,
            "kind": "numbered_3",
            "title": "Gelecek Çalışmalar",
            "takeaway": "Üç adım açık zayıflıkları hedefler.",
            "items": [
                ("1. Harici SSO", "Kimlik sağlayıcı + microsoftonline.com; yeni test."),
                ("2. Canlı Oltalama", "~%53–54 URL recall boşluğunu kapatmak."),
                ("3. Ağ & MV3", "Konut IP/CAPTCHA; >=88 eşiği iyileştirmesi."),
            ],
            "notes": (
                "Süre: ~45 saniye. "
                "Gelecek çalışmalarımız doğrudan ölçtüğümüz sınırlılıklardan doğuyor. İlk mühendislik adımı, hem Set L'de "
                "40/40 hem de Set R-v2'de kalan 3 hatanın 2'sine yol açan harici SSO form kuralını ve microsoftonline.com "
                "eksiğini çözüp yepyeni bir ön kayıtlı ayrılmış kümede doğrulamak. İkinci ve en büyük araştırma adımı, "
                "yaklaşık %53-54 düzeyindeki gerçek dünya URL oltalama yakalama oranını iyileştirmek ve daha büyük bir "
                "canlı oltalama kümesinde tam DOM boru hattını güvenli biçimde ölçmek. Üçüncü adım ise konut IP'si "
                "kısıtlamalarını incelemek ve eklentideki 88 eşiğinin erken dönüş davranışını optimize etmek. "
                "Sorulursa: Mevcut dört dondurulmuş arşive kesinlikle dokunulmayacak, yeni deneyler ayrı yapılacaktır."
            ),
        },

        # ---------------- SLIDE 18: THANK YOU (<=35 words) ----------------
        {
            "num": 18,
            "kind": "closing",
            "title": "Teşekkürler — Sorularınız?",
            "subtitle": "CloakTrace-AI: İlk Ziyarette Adli Kanıt ve Ön Kayıtlı Denetim",
            "meta": [
                "4 Dondurulmuş Arşiv · 3.243 SHA-256 · 68/68 Pytest · 0 Gizli Anahtar",
                "İletişim: [e-posta@universite.edu.tr]  |  Yedek Slaytlar: 19–25",
            ],
            "notes": (
                "Süre: ~30 saniye. "
                "Dinlediğiniz ve değerli zamanınızı ayırdığınız için çok teşekkür ederim hocam. Sunum boyunca tüm "
                "bulgularımızı dört dondurulmuş arşivdeki doğrulanmış verilere dayandırarak hem kanıtladığımız "
                "katkıları hem de açık kalan zayıflıklarımızı şeffafça aktarmaya çalıştım. Hemen arkada Türkçe-"
                "İngilizce terimler sözlüğü, E2 v3.1 tam 4-model tablosu, Wilson ve McNemar hesaplamaları, dört "
                "arşivin SHA-256 tekrarlanabilirlik tablosu, araştırma yolculuğumuzda bulup düzelttiğimiz gerçek "
                "hatalar ve IEEE makalesindeki orijinal grafikler için yedi yedek slayt hazırladım. Şimdi tüm "
                "sorularınızı ve önerilerinizi dinlemekten memnuniyet duyarım. "
                "Sorulursa: Soru geldiğinde ilgili yedek slayta (19–25) geçerek tam veriyi doğrudan gösterebilirsiniz."
            ),
        },

        # =====================================================================
        # BACKUP SLIDES (19–25)
        # =====================================================================
        {
            "num": 19,
            "kind": "table_slide",
            "badge": "YEDEK 1 / 7",
            "title": "Temel Terimler Sözlüğü (Türkçe + İngilizce)",
            "headers": ["Terim (EN)", "Türkçe Karşılığı", "Kısa Açıklama"],
            "rows": [
                ["Phishing", "Oltalama / Kimlik avı", "Şifre çalmak için marka taklidi yapan sahte giriş sayfası."],
                ["Cloaking", "Gizleme / Kılık değiştirme", "Botlara yem sayfa, gerçek kullanıcıya oltalama formu sunma."],
                ["Ephemeral URL", "Tek kullanımlık bağlantı", "İlk ziyarette yanıp 2. ziyarette 404 dönen tek seferlik link."],
                ["Headless browser", "Başsız tarayıcı", "Penceresiz Chrome (--headless=new); 'HeadlessChrome' UA sızdırır."],
                ["DOM", "Belge Nesne Modeli", "Tarayıcı JavaScript çalıştırdıktan sonraki canlı sayfa ağacı."],
                ["Manifest V3 (MV3)", "Chrome Eklenti Sürüm 3", "İçerik betiği ile arka plan ekran görüntüsünü ayıran eklenti yapısı."],
                ["SHA-256 & Ed25519", "Özetleme & Sayısal İmza", "Yerel toplayıcı anahtarı dağıtılmaz; arşivler imha edilmiş anahtarla mühürlü, doğrulama harici açık anahtarla."],
                ["RDAP / age_at_seen", "Kayıt Verisi / İlk Görülme Yaşı", "Alan adı tescil tarihini JSON ile veren protokol; ilk tespit yaşı."],
                ["Wilson GA & McNemar", "Güven Aralığı & Eşleştirilmiş Test", "Küçük oranlar için %95 aralık; aynı sayfalarda kesin kıyas testi."],
                ["Held-out & Pre-reg", "Ayrılmış Küme & Ön Kayıt", "Görülmemiş test; ön kayıt E2 v3.1'de dahili SHA-256 özetiyle, v3.3 ve v2'de GitHub ile kilitlendi."],
            ],
            "notes": (
                "Yedek Slayt 1 — Temel Terimler Sözlüğü. "
                "Oltalama veya kriptografi uzmanı olmayan öğretim üyeleri ya da jüri üyeleri sunum sırasında geçen "
                "teknik bir kavramın tam karşılığını sorduğunda hemen bu tabloyu açabilirsiniz. Özellikle cloaking "
                "(gizleme), ephemeral URL (tek kullanımlık bağlantı), DOM (Belge Nesne Modeli), Manifest V3, RDAP "
                "kayıt yaşı ve Wilson güven aralığı kavramlarının tek cümlelik sade Türkçe karşılıklarını bir arada "
                "gösterir. Tablodaki her terim ve tanım, proje öğrenme kitabımızın 17. bölümündeki kapsamlı sözlükle "
                "birebir tutarlıdır. "
                "Sorulursa: SHA-256 ve Ed25519 veriyi şifrelemez; yalnızca dosya bütünlüğünü ve imzalayanı doğrular."
            ),
        },

        {
            "num": 20,
            "kind": "table_slide",
            "badge": "YEDEK 2 / 7",
            "title": "E2 v3.1 Tam 4-Model ve Alt Grup Tablosu (Test N = 520)",
            "headers": ["Model (Özellik)", "Doğruluk (%95 GA)", "Kesinlik / Duyarlılık", "FPR (%95 GA)", "ROC-AUC", "Yeni Meşru FPR (n=94)"],
            "rows": [
                ["A: URL sözcüksel (30)", "%80,96 [77,4–84,1]", "%86,10 / %73,85", "%11,92 [8,5–16,4]", "0,8860", "%13,8 (13/94)"],
                ["B: A + Benzerlik (36)", "%82,69 [79,2–85,7]", "%88,64 / %75,00", "%9,62 [6,6–13,8]", "0,8976", "%10,6 (10/94)"],
                ["C: A + RDAP yaşı (36)", "%85,77 [82,5–88,5]", "%85,77 / %85,77", "%14,23 [10,5–19,0]", "0,9352", "%20,2 (19/94)"],
                ["D: Tümü (42)", "%83,46 [80,0–86,4]", "%82,22 / %85,38", "%18,46 [14,2–23,6]", "0,9282", "%23,4 (22/94)"],
                ["C Karıştırma (20x)", "%81,92 +/- %0,76", "Duyarlılık: %76,27", "Seed-42 p = 0,0127", "0,8863", "Kazanç +4,8 -> ~+1 puan"],
                ["Holm McNemar (m=4)", "C vs A: p = 0,0291", "D vs B: p = 0,7343", "D vs A: p = 0,4361", "D vs C: p = 0,1071", "Eski oltalama >3y: 2/11"],
            ],
            "notes": (
                "Yedek Slayt 2 — E2 v3.1 Tam Tablosu. "
                "Hocanız E2 v3.1'in tüm kesinlik, duyarlılık, ROC-AUC, Holm p değerleri veya duyarlılık analizlerini "
                "sorarsa bu slayta geçin. Tüm veriler research/results/e2_v3_1/metrics.json dosyasından birebir "
                "alınmıştır. Kök-alan-adı tam vaka duyarlılığında (n=461, eksik RDAP hariç) C vs A ham p = 0,092, "
                "Holm p = 0,370'tir. Ham normalize edilmemiş tam URL'lerde ise Model D %88,08'e çıkar (D vs A ham "
                "p = 0,029, Holm p = 0,117). Ayrıca meşru kaynak dağılımında Tranco alan adlarının %96,6–99,1'i 3 "
                "yaşından büyükken Show HN sitelerinin %76,9–78,8'i 1 yaşın altındadır; RDAP köklü sitelerde özgüllüğü "
                "%87,6'dan %93,4'e çıkarırken yeni sitelerde %86,2'den %79,8'e düşürür. "
                "Sorulursa: Eksik RDAP (143/1.300) ana analizde ayrı durum olarak korunmuştur."
            ),
        },

        {
            "num": 21,
            "kind": "two_col_highlight",
            "badge": "YEDEK 3 / 7",
            "title": "Wilson %95 Güven Aralığı ve Kesin McNemar Hesabı",
            "takeaway": "Tahtada 30 saniyede açıklanabilecek iki temel istatistik hesabı.",
            "left_title": "Wilson %95 GA — Neden 0/12 != %0?",
            "left_bullets": [
                "Normal yaklaşım 0/12 için hatalı [%0, %0] verir.",
                "Wilson üst sınırı (k=0, n=12): 3,84 / 15,84 = %24,25.",
                "Set R1 (15/155) -> [%6,0–%15,4]; Set R-v2 (3/72) -> [%1,4–%11,6].",
            ],
            "right_title": "Kesin Çift Yönlü McNemar — Set R-v2",
            "right_bullets": [
                "Aynı 72 sayfada uyumsuz çiftler: b = 8, c = 0 (n = 8).",
                "8-0 veya 0-8 olasılığı: p = 2 x (1/2)^8 = 2/256 = 0,0078125.",
                "E3 geçici (20-0): p = 2 x (1/2)^20 = 1,91e-06 (asla 0.0 yazılmaz).",
            ],
            "notes": (
                "Yedek Slayt 3 — İstatistik Hesapları. "
                "Eğer hocanız 'Bu p değerini ve güven aralığını nasıl hesapladınız?' diye sorarsa bu slaytı gösterin. "
                "Solda Wilson aralığının neden 0/12 için %24,25 üst sınır verdiğini sade formülle görüyorsunuz: sıfır "
                "gözlemde bile örneklem küçükse belirsizlik geniştir. Sağda ise eşleştirilmiş kesin McNemar testinin "
                "yazı-tura mantığı var: 72 sayfada yalnızca iki sürümün anlaşamadığı 8 sayfaya bakıyoruz; 8'de 8 "
                "düzeltmenin şans eseri iki yönden birinde görülme olasılığı 2 bölü 256, yani 0,0078125'tir. Aynı "
                "mantıkla E3'teki 20'ye 0 kanıt korunması 2 bölü 2 üzeri 20, yani 1,91e-06 verir. "
                "Sorulursa: Çoklu karşılaştırmada (E2 v3.1, m=4) Holm-Bonferroni adımlı düzeltmesi uygulanmıştır."
            ),
        },

        {
            "num": 22,
            "kind": "table_slide",
            "badge": "YEDEK 4 / 7",
            "title": "Tekrarlanabilirlik ve Dondurulmuş Arşiv Doğrulaması",
            "headers": ["Arşiv Paketi", "Dosya / Boyut", "SHA-256 (İlk/Son)", "Çevrimdışı Doğrulanan Kapsam"],
            "rows": [
                ["E3 v3.2", "61 / 0,96 MB", "ba942291976d...86ff6fef", "60/60 SHA-256, 3/3 strict Ed25519, işaret değişmezliği, 9/9 test"],
                ["E2 v3.1", "1.317 / 2,53 MB", "b7dc3ba53d65...dcea1b32", "1.316/1.316 SHA-256, 1.300 RDAP'tan tam yeniden üretim, 6/6 test"],
                ["E3 v3.3-benign", "1.506 / 41,78 MB", "15536a6a0b77...5a6f7d9", "1.505/1.505 SHA-256, 455/455 HTML 0 fark, 12/12 Ed25519, 6/6 test"],
                ["E3 benign v2", "363 / 16,54 MB", "5f51288497d0...2deeb21d", "362/362 SHA-256, 72/72 HTML v1&v2 0 fark, 12/12 Ed25519, 7/7 test"],
                ["Sabit Ortam", "REPRODUCTION.md", "scikit-learn==1.9.0", "numpy==2.4.6 | Python 3.14.6 | 0 gizli anahtar | 68/68 tam pytest"],
            ],
            "notes": (
                "Yedek Slayt 4 — Tekrarlanabilirlik Tablosu. "
                "Bu tablo, projedeki dört dondurulmuş arşivin tam dosya sayısını, boyutunu, SHA-256 özetini ve "
                "çevrimdışı doğrulanabilen kapsamını özetler. Toplamda 3.243 dosya sağlamasının tamamı doğrulanmış "
                "ve arşivlerin hiçbirinde gizli anahtar bulunmamıştır. Tam repo test paketi 68/68 testten sıfır "
                "atlama ile geçmektedir. Önemli ayrıntı: E2 v3.1'in birebir tekrarı için scikit-learn==1.9.0 ve "
                "numpy==2.4.6 sabitlenmelidir; 1.9.1/2.5.4 altında Model D doğruluğu %83,46'dan %83,65'e küçük bir "
                "kayma gösterir. Ayrıca çift-kör hakemlikte imzalı manifestler makine adını içerdiği için ham ZIP'ler "
                "kabul sonrası paylaşılır. "
                "Sorulursa: Uzak GitHub ön kayıt commit'leri b99f1ce7 (v3.3) ve 1084423b (v2) olarak kayıtlıdır."
            ),
        },

        {
            "num": 23,
            "kind": "table_slide",
            "badge": "YEDEK 5 / 7",
            "title": "Araştırma Yolculuğu: Bulunan ve Düzeltilen Gerçek Hatalar",
            "headers": ["Tespit Edilen Sorun", "Neden Önemliydi?", "Nasıl Çözüldü / Raporlandı?"],
            "rows": [
                ["1. E3 v3.2'de 0/12 yanılgısı", "Wilson üst sınırı %24,3 idi; gerçek FPR gizleniyordu.", "155 gerçek sitelik E3 v3.3-benign ile %9,7 ölçüldü."],
                ["2. E2 v3 yaş & URL karıştırması", "Eğitim/test yaşı çok farklıydı (484g vs 38g); yol sızıntısı vardı.", "E2 v3.1'de kök alan adı, age_at_seen ve yaş denge kapısı kuruldu."],
                ["3. 'p = 0.0' yuvarlama hatası", "Matematiksel p değeri asla tam sıfır olamaz.", "Log-uzaylı bilimsel gösterime geçildi (ör. 1,78e-15)."],
                ["4. Geçici klasördeki imzalar", "E3 v3.2'de yalnızca 3 örnek ZIP içinden doğrulanabiliyordu.", "Sonraki paketlerde 455 & 72 ham HTML + 12'şer vaka eklendi."],
                ["5. Kütüphane sürüm kayması", "sklearn 1.9.1'de Model D %83,46 -> %83,65 kayıyordu.", "REPRODUCTION.md ile 1.9.0 ve numpy 2.4.6 sabitlendi."],
                ["6. Wi-Fi kesintisi (Deneme 1)", "213. adayda (31 geçerli sayfadan sonra) ağ kopup 354 adayı hatalı düşürdü.", "DEVIATIONS.md'ye yazıldı; kural/aday değişmeden temiz koşu yapıldı."],
            ],
            "notes": (
                "Yedek Slayt 5 — Araştırma Yolculuğu. "
                "Profesörler yalnızca parlak son tabloları değil, öğrencinin süreç boyunca hangi bilimsel hataları "
                "yakalayıp düzelttiğini görmeyi çok sever. Bu slaytta kendi iç denetimlerimizde yakaladığımız altı "
                "temel sorunu ve çözümünü özetledik: 0/12'nin gerçek dünya hatasını gizlemesi, E2 v3 pilotundaki yaş "
                "kayması ve URL yolu sızıntısı, p = 0.0 yuvarlama hatası, E3 v3.2'de geçici klasörlerin kaybolması, "
                "scikit-learn 1.9.0 vs 1.9.1 sürüm hassasiyeti ve E3 benign v2'deki Wi-Fi kesintisinin DEVIATIONS.md "
                "ile şeffaf biçimde belgelenmesi. "
                "Sorulursa: E2 v3 pilotunu silmedik; eski pilot olarak koruyup v3.1 ile neden yenilediğimizi belgeledik."
            ),
        },

        {
            "num": 24,
            "kind": "paper_figs",
            "badge": "YEDEK 6 / 7",
            "title": "IEEE Makalesindeki Orijinal Yayın Grafikleri (Şekil 2, 3 ve 4)",
            "images": [
                ("paper/figures/fig2_e3_cloaking_capture.png", "Makale Şekil 2: E3 v3.2 Gizleme & Geçici Kanıt"),
                ("paper/figures/fig3_e2_rdap_tradeoff.png", "Makale Şekil 3: E2 v3.1 RDAP & Yaş Maliyeti"),
                ("paper/figures/fig4_benign_fpr_and_fixes.png", "Makale Şekil 4: Meşru Giriş FPR & Kök Nedenler"),
            ],
            "notes": (
                "Yedek Slayt 6 — Makale Grafikleri Referansı. "
                "IEEE konferans makalemizdeki (paper/main.tex) orijinal İngilizce yayın grafiklerini tek ekranda "
                "karşılaştırmak gerekirse bu slayta geçebilirsiniz. Tüm grafikler dondurulmuş JSON dosyalarından "
                "doğrudan paper/generate_figures.py betiği ile üretilmiştir; elle girilmiş hiçbir veri yoktur. Sol "
                "üstte E3 v3.2 gizleme ve tek kullanımlık kanıt grafiği, sağ üstte E2 v3.1 dört-model ve yanıltıcı "
                "yaş takası, altta ise Set L, Set R1 ve ayrılmış Set R-v2 yanlış pozitif karşılaştırması yer alır. "
                "Sorulursa: Tüm bu grafikler paper/cloaktrace_ai_ieee_overleaf.zip içinde vektörel PDF olarak hazırdır."
            ),
        },

        {
            "num": 25,
            "kind": "qa_summary",
            "badge": "YEDEK 7 / 7",
            "title": "Soru-Cevap Hazırlığı — 25 Olası Soru (Konuşmacı Notlarında)",
            "takeaway": "Bu slaydın konuşmacı notlarında en olası 25 öğretim üyesi sorusu ve kısa dürüst Türkçe yanıtları yer alır.",
            "bullets": [
                "Neden 72 sayfa? -> Ön kayıt kilidine sadık kalındı (1.265 kilitli havuz 72 sayfada tükendi).",
                "Neden recall ~%53-54? -> URL katmanı açık zayıflığı; iddia ilk ziyaret kanıtı ve kural FPR'sidir.",
                "Labda %100 anlamlı mı? -> Gerçek dünya için değil; 3 toplayıcının nedensel kıyaslaması için anlamlı.",
                "Yenilik nedir? -> Ziyaret #1 MV3+Ed25519, --headless=new UA sızıntısı, RDAP maliyeti, ayrılmış kural testi.",
                "Etik? -> Yalnızca pasif yükleme, 0 şifre gönderimi, robots.txt uyumu, yerel 127.0.0.1 gizleme labı.",
            ],
            "notes": QA_25_TURKISH,
        },
    ]
