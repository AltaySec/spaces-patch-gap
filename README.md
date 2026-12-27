# Spaces Patch Gap

**About 2.9% of public Gradio apps on Hugging Face Spaces are up (running or asleep) and clearly meet the stated conditions of a high or critical Gradio advisory, while matching version numbers alone would flag 94.1%.**

That is roughly 17,700 apps instead of 572,409. Most of them are old and idle: in the sample, 88% of them were asleep and 82% had not been changed for more than two years. About 2,100 (0.3% of all apps) were running at the snapshot.
Another group is unclear from public files; counting all of it as risky gives 7.4%.

![From flagged to applies](figures/1-from-flagged-to-applies-en.png)

| Step | Apps | Share of all apps | 95% interval |
|---|---:|---:|---:|
| 1. Version is in the range of at least one of 25 high or critical advisories | 572,409 | 94.1% | full count |
| 2. ... and the app is up (running or asleep) | 266,809 | 43.9% | full count |
| 3a. ... and at least one advisory **applies or is unclear** | about 45,000 | 7.4% | 7.0% to 7.8% |
| 3b. ... and at least one advisory **clearly applies** | **about 17,700** | **2.9%** | 2.6% to 3.2% |

Snapshot: 27-28 December 2026. 608,096 public Gradio Spaces with a readable version. Steps 1 and 2 count every app. Step 3 comes
from a random sample of 6,000 apps drawn from step 2.

**An old version does not mean that an app was broken into, and "applies" does not mean "exploitable".** We did not look for break-ins and did not test any app.

## If you quote this

- Give the two numbers together: 2.9% (app is up and the conditions are clearly met) next to 94.1% (version match only).
- Write "meet the stated conditions of an advisory". Words like "vulnerable", "hackable" or "hacked" say more than we measured.
- "Up" includes sleeping apps, which start again when someone opens them. Running at the snapshot: about 2,100 apps.
- The gap has two parts: about half of the flagged apps are not up (94.1% becomes 43.9%), and most of the rest do not meet a condition (43.9% becomes 2.9%).
- These are numbers for 27-28 December 2026. Apps are counted, not people or projects.

## Why most alarms do not hold

One alarm is one app and one advisory. On apps that are up, 92.7% of the alarms do not hold, 2.1% hold and 5.3% are unclear.

![Why alarms fail](figures/2-why-alarms-fail-en.png)

Eight of the 25 advisories cannot apply to an app that runs on Spaces:

- **One is not in the package at all.** CVE-2023-6572 is rated critical and covers every release before 4.14. Its fix changes one workflow
  file in the project's own GitHub repository. Nothing that users install was affected.
- **Three need Windows or macOS.** Spaces run in Linux containers.
- **Three need a server on your own computer or a `share=True` tunnel.** Gradio refuses or ignores `share` inside Spaces. We checked this in all 288 releases from 3.1.
- **One is switched off by Gradio itself.** CVE-2026-134825 covers 6.27 to 6.31, but the affected token lookup returns nothing inside a Space.

Others start too early: the official range says "every version before the fix", but the affected route or function was added
later. And several need one specific component, such as a file explorer, that few apps use.

## Where the risk really is

![By release](figures/3-by-release-en.png)

Among apps that are up, about 93% on 3.3.1 to 3.50 and 90% on 4.0 to 4.36.0 clearly meet a condition. Gradio 5.4 to 5.7 adds a denial-of-service flaw in a dependency. Releases from 5.8 to 6.15
are flagged just as often, but almost none meets a condition. For 4.36.1 to 4.44, files alone cannot settle it.
For releases before 3.33 the condition that is met is the outgoing-request flaw of the `/file` route; its file-read flaw starts at 3.33.
Counting only advisories that allow file reads, the share is 1.3% of all apps (1.1% to 1.5%), about 7,900 apps.
If your Space is on a release before 5.8, update `sdk_version` in `README.md` first.

## Check your own app

The checker reads your files, makes no network request and runs none of your code.

```bash
git clone https://github.com/AltaySec/spaces-patch-gap && pip install ./spaces-patch-gap
git clone https://huggingface.co/spaces/YOU/YOUR-SPACE
spaces-patch-gap YOUR-SPACE
spaces-patch-gap path/to/requirements.txt --host linux
```

```text
Gradio 4.10.0: a version scanner reports 20 high or critical advisories. 4 apply to this app, 2 are unclear, 14 do not apply.
  APPLIES         CVE-2023-51449   high      version, code and the stated conditions all match
                  https://github.com/advisories/GHSA-6qm2-wpxq-7qh2
  ...
  does not apply  CVE-2023-6572    critical  the flaw is not in the installed package
```

It works on one folder at a time. There is no bulk mode, on purpose.

## Limits

- **"Applies" is not "exploitable".** It means that every condition written in the advisory that can be read from public files is met.
- **The conditions are ours.** Ranges and severities are official. The 25 conditions in [rules.json](spaces_patch_gap/rules.json) were written by us,
  with a link to each advisory, and have not yet been reviewed by an outside expert.
- We only narrow official ranges, never widen them. If an official range is too short, we inherit the error.
- Code presence was checked by text pattern in 366 tagged Gradio releases, not by running them.
- We read the app file, up to 10 local modules it imports and `requirements.txt`. An interface built in another way can be missed.
- A sleeping Space wakes up when someone opens it, so it counts as up. Some may fail to start. Only 20,983 flagged apps were running
  at the snapshot; in the sample, 9.7% of those clearly meet a condition (7.3% to 12.6%).
- One advisory (CVE-2024-47870) depends on how the hosting proxy treats headers. That cannot be read from files, so it stays "unclear".
- Moderate and low advisories are outside the count. Docker Spaces and 20,856 Gradio Spaces without a version are not covered.
- Hugging Face may have protections of its own that we cannot see. They would make the real number smaller.
- Apps are counted, not projects. The 397 sampled apps where an advisory clearly applies have 306 distinct app files; the others are copies of one another.
- The second reading was done by an automatic reader, not by a person, and not by an outside party. See [the method](#method).

## Method

1. List of Gradio Spaces and their versions: `cfahlgren1/hub-stats`, revision `6fb8ff20e2eb`.
2. Status of every app: the public status field of the Hub API. **No request was sent to any app.**
3. Advisories: all 25 high or critical Gradio records in the GitHub Advisory Database. Our version matching gave the same answer as the OSV service for 22 of 22 tested releases.
4. Conditions: package, operating system, hosting, code presence, component, dependency version, loading of other Spaces.
5. Sample: 6,000 apps, seed 20261227. Intervals are 95% Wilson intervals.
6. Second reading: we read 50 random apps from the sample again one by one against the advisory texts, and one verdict was wrong. A further 40 apps from the "applies" group showed one more gap. After that we tightened three component rules and one version rule and ran everything again. This lowered the headline from 3.2% to 2.9%. The reader was automatic, belonged to the same study and could see the original verdict, so this is not an independent check.
7. Later audit: a second automatic reader, with code of its own and a new random sample of 400 apps (seed 7781), found a clearly applying advisory in 22 of them. That is 2.4% of all apps (1.6% to 3.6%), in line with the main estimate. All 400 apps were still up when it looked. It also read 60 apps one by one and found no verdict that contradicts the rules as written. It narrowed one effect label (file reads through CVE-2023-51449 start at 3.33.0) and fixed the checker so that a lone requirements.txt no longer yields "component not found". This reader was not a person either.

The study scripts keep names in a local work folder and write only totals. Please do not use them to build target lists.

## Earlier work

[Gu et al. (CCS 2026)](https://arxiv.org/abs/2606.30373) counted apps by Gradio version for five CVEs and found 139,475, which is 14.34% of the AI apps in their study. They
write that this is a version-based metric of patch adoption, not a guarantee of exploitability. We add the next step: is the app up, and are the conditions met?
Of those five CVEs, public records say that two concern workflow files of the Gradio project (CVE-2023-6572, CVE-2024-1540), one was withdrawn from
the GitHub database (CVE-2024-39236) and one concerns the share tunnel (CVE-2024-47867). The fifth, CVE-2024-1728, does apply to Spaces. This does not change what that paper measured, which is how slowly patches are adopted.

## Data

| File | Content |
|---|---|
| `data/summary.json` | Every number in this text |
| `data/by_advisory.csv` | 25 advisories: flagged, up, applies, unclear, condition |
| `data/alarm_reasons.csv` | Why alarms hold or fail, sample |
| `data/alarm_reasons_all_apps.csv` | Reasons that depend on the version only, all apps |
| `data/by_version_line.csv`, `by_version.csv`, `by_year.csv`, `by_likes.csv`, `by_status.csv` | Breakdowns |

No app, user or organisation is named. Groups under 10 are merged or shown as `<10`.

## Rebuild

```bash
pip install -r requirements.txt
./run_all.sh work 6fb8ff20e2ebf3a96fc291f88c7e9b00de1d3c38
```

The status field changes every hour, so a new run gives a new snapshot.

## Cite

> Yurtsevenler, F. E. (2026). *Spaces Patch Gap: how many version alarms on public Gradio apps really apply* (version 1.0.0). AltaySec. https://altaysec.com.tr/arastirmalar/spaces-yama-borcu

```bibtex
@misc{yurtsevenler2026spacespatchgap,
  author       = {Yurtsevenler, Fevzi Ege},
  title        = {Spaces Patch Gap: how many version alarms on public Gradio apps really apply},
  year         = {2026},
  version      = {1.0.0},
  organization = {AltaySec},
  url          = {https://altaysec.com.tr/arastirmalar/spaces-yama-borcu}
}
```

Code: Apache-2.0. Tables, figures and rules: CC BY 4.0. Sources and terms: [SOURCES.md](SOURCES.md). Contact: info@altaysec.com.tr

---

# Türkçe

**Hugging Face Spaces'teki açık Gradio uygulamalarının yaklaşık %2,9 kadarı ayakta (çalışıyor ya da uyuyor) ve yüksek ya da kritik bir Gradio açığının yazılı koşullarını açıkça sağlıyor; yalnız sürüm numarasına bakılsaydı %94,1 işaretlenecekti.**

Yani 572.409 yerine yaklaşık 17.700 uygulama. Bunların çoğu eski ve kendi hâline bırakılmış: örneklemde %88 kadarı uyuyordu, %82 kadarına iki yıldan uzun süredir dokunulmamıştı. O anda çalışanlar yaklaşık 2.100 uygulama (tüm uygulamaların %0,3 kadarı).
Bir grup da herkese açık dosyalardan anlaşılamıyor; onların hepsi riskli sayılırsa oran %7,4 olur.

![İşaretliden geçerliye](figures/1-from-flagged-to-applies-tr.png)

| Adım | Uygulama | Tüm uygulamalara oranı | %95 aralık |
|---|---:|---:|---:|
| 1. Sürümü, yüksek ya da kritik 25 açıktan en az birinin aralığında | 572.409 | %94,1 | tam sayım |
| 2. ... ve uygulama ayakta (çalışıyor ya da uyuyor) | 266.809 | %43,9 | tam sayım |
| 3a. ... ve en az bir açık **geçerli ya da belirsiz** | yaklaşık 45.000 | %7,4 | %7,0 - %7,8 |
| 3b. ... ve en az bir açık **açıkça geçerli** | **yaklaşık 17.700** | **%2,9** | %2,6 - %3,2 |

Anlık görüntü: 27-28 Aralık 2026. Sürümü okunabilen 608.096 açık Gradio uygulaması. İlk iki adım bütün uygulamaları sayar. Üçüncü adım, ikinci
adımdan rastgele seçilen 6.000 uygulamaya dayanır.

**Eski sürüm, ele geçirilmiş uygulama demek değildir. "Geçerli" de "sömürülebilir" demek değildir.** Biz ele geçirilme aramadık ve hiçbir uygulamayı sınamadık.

## Alıntı yapacaksan

- İki sayıyı birlikte ver: %2,9 (uygulama ayakta ve koşullar açıkça sağlanıyor) ile %94,1 (yalnız sürüm eşleşmesi).
- "Bir açığın yazılı koşullarını sağlıyor" de. "Açık var", "hacklenebilir" ya da "hacklendi" demek, ölçtüğümüzden fazlasını söyler.
- "Ayakta", uyuyan uygulamaları da kapsar; biri açınca yeniden başlarlar. O anda çalışan yaklaşık 2.100 uygulama var.
- Farkın iki parçası var: işaretli uygulamaların yaklaşık yarısı ayakta değil (%94,1, %43,9 olur), kalanların çoğu da koşulları sağlamıyor (%43,9, %2,9 olur).
- Sayılar 27-28 Aralık 2026 anına ait. Sayılan şey uygulamadır; kişi ya da proje değil.

## Uyarıların çoğu neden boşa çıkıyor?

Bir uyarı, bir uygulama ile bir açığın eşleşmesidir. Ayaktaki uygulamalarda uyarıların %92,7 kadarı geçersiz, %2,1 kadarı geçerli, %5,3 kadarı belirsiz.

![Uyarılar neden boşa çıkıyor](figures/2-why-alarms-fail-tr.png)

25 açığın sekizi, Spaces'te çalışan bir uygulamada geçerli olamaz:

- **Biri kurulan pakette hiç yok.** CVE-2023-6572 kritik sayılıyor ve 4.14 öncesindeki her sürümü kapsıyor. Düzeltmesi, projenin kendi GitHub deposundaki
  tek bir iş akışı dosyasını değiştiriyor. Kullanıcının kurduğu hiçbir şey etkilenmemiş.
- **Üçü Windows ya da macOS istiyor.** Spaces, Linux kapsayıcılarında çalışır.
- **Üçü kendi bilgisayarındaki bir sunucuyu ya da `share=True` tünelini istiyor.** Gradio, Spaces içinde `share` ayarını reddeder ya da yok sayar. Bunu 3.1'den sonraki 288 sürümün hepsinde denetledik.
- **Birini Gradio kendisi kapatıyor.** CVE-2026-134825, 6.27 ile 6.31 arasını kapsıyor. Ama ilgili jeton araması Space içinde boş dönüyor.

Bazılarının aralığı gereğinden erken başlıyor: resmî kayıt "düzeltmeden önceki her sürüm" diyor, oysa ilgili yol ya da işlev sonradan eklenmiş.
Birkaçı da dosya gezgini gibi, az uygulamada bulunan tek bir bileşeni istiyor.

## Risk gerçekte nerede?

![Sürüme göre](figures/3-by-release-tr.png)

Ayaktaki uygulamalarda, 3.3.1-3.50 sürümlerindekilerin yaklaşık %93 kadarı, 4.0-4.36.0 sürümlerindekilerin yaklaşık %90 kadarı bir koşulu açıkça sağlıyor. 5.4 ile 5.7 arasında bir de bağımlılıktan gelen hizmet engelleme açığı var. 5.8 ile 6.15 arası
da aynı sıklıkta işaretleniyor ama neredeyse hiçbiri koşulları sağlamıyor. 4.36.1 ile 4.44 arasında ise yalnız dosyalara bakarak karar verilemiyor.
3.33'ten eski sürümlerde sağlanan koşul, `/file` yolunun dışarıya istek kusurudur; aynı yolun dosya okuma kusuru 3.33'te başlar.
Yalnız dosya okumaya izin veren açıklar sayılırsa oran tüm uygulamaların %1,3 kadarı (%1,1 - %1,5), yaklaşık 7.900 uygulama.
Space'in 5.8'den eskiyse önce `README.md` içindeki `sdk_version` satırını güncelle.

## Kendi uygulamanı denetle

Denetleyici dosyalarını okur. Ağa istek atmaz, kodunu çalıştırmaz.

```bash
git clone https://github.com/AltaySec/spaces-patch-gap && pip install ./spaces-patch-gap
git clone https://huggingface.co/spaces/SEN/SPACE-ADIN
spaces-patch-gap SPACE-ADIN --lang tr
spaces-patch-gap yol/requirements.txt --host linux --lang tr
```

Her seferinde tek klasöre bakar. Toplu tarama kipi bilerek yok.

## Sınırlar

- **"Geçerli", "sömürülebilir" demek değildir.** Uyarıda yazan ve herkese açık dosyalardan okunabilen koşulların hepsi sağlanıyor demektir.
- **Koşulları biz yazdık.** Aralıklar ve önem dereceleri resmî. [rules.json](spaces_patch_gap/rules.json) içindeki 25 koşul bize ait; her birinde uyarının
  bağlantısı var. Dışarıdan bir uzman henüz gözden geçirmedi.
- Resmî aralıkları yalnız daraltıyoruz, hiç genişletmiyoruz. Resmî aralık eksikse o hata bize de geçer.
- Kodun hangi sürümde olduğuna 366 Gradio sürümünde metin örüntüsüyle bakıldı; sürümler çalıştırılmadı.
- Uygulama dosyası, onun çağırdığı en çok 10 depo içi modül ve `requirements.txt` okundu. Başka yolla kurulan arayüz gözden kaçabilir.
- Uyuyan bir Space, biri açınca uyanır; bu yüzden ayakta sayıldı. Bir kısmı açılamayabilir. O anda çalışan işaretli uygulama sayısı yalnız 20.983;
  örneklemde bunların %9,7 kadarı bir koşulu açıkça sağlıyor (%7,3 - %12,6).
- CVE-2024-47870, barındırma vekilinin başlıklara nasıl davrandığına bağlı. Dosyalardan okunamadığı için "belirsiz" kaldı.
- Orta ve düşük önemdeki açıklar sayımın dışında. Docker Space'leri ve sürümü yazmayan 20.856 Gradio Space'i kapsanmıyor.
- Hugging Face'in bizim göremediğimiz korumaları olabilir. Varsa gerçek sayı daha küçüktür.
- Sayılan şey uygulamadır, proje değil. Örneklemde bir açığın açıkça geçerli olduğu 397 uygulamada 306 farklı uygulama dosyası var; kalanı birbirinin kopyası.
- İkinci okumayı bir insan ya da dışarıdan biri değil, otomatik bir okuyucu yaptı. Ayrıntısı yöntem bölümünde.

## Yöntem

1. Gradio uygulamaları ve sürümleri: `cfahlgren1/hub-stats`, `6fb8ff20e2eb` sürümü.
2. Her uygulamanın durumu: Hub API'sinin herkese açık durum alanı. **Hiçbir uygulamaya istek gönderilmedi.**
3. Açıklar: GitHub Advisory Database'deki yüksek ya da kritik 25 Gradio kaydı. Sürüm eşleştirmemiz, denenen 22 sürümün 22'sinde OSV hizmetiyle aynı sonucu verdi.
4. Koşullar: paket, işletim sistemi, barındırma, kodun varlığı, bileşen, bağımlılık sürümü, başka Space yükleme.
5. Örneklem: 6.000 uygulama, tohum 20261227. Aralıklar %95 Wilson aralığıdır.
6. İkinci okuma: örneklemden rastgele 50 uygulama uyarı metinleriyle karşılaştırılarak tek tek yeniden okundu, bir karar yanlıştı. Geçerli denenlerden okunan 40 uygulama bir eksik daha gösterdi. Bunun üzerine üç bileşen kuralını ve bir sürüm kuralını daralttık, her şeyi yeniden koştuk. Ana sayı %3,2'den %2,9'a indi. Okuyan otomatikti, aynı çalışmanın parçasıydı ve ilk kararı görüyordu; yani bağımsız bir denetim değil.
7. Sonraki denetim: kendi koduyla çalışan ikinci bir otomatik okuyucu, yeni bir rastgele örneklemde (400 uygulama, tohum 7781) 22 uygulamada açıkça geçerli bir açık buldu. Bu, tüm uygulamaların %2,4 kadarı (%1,6 - %3,6) eder ve ana tahminle uyumlu. Baktığında 400 uygulamanın hepsi hâlâ ayaktaydı. Ayrıca 60 uygulamayı tek tek okudu; yazılı kurallarla çelişen karar çıkmadı. Bir etki etiketini daralttı (CVE-2023-51449 üzerinden dosya okuma 3.33.0'da başlıyor) ve denetleyiciyi düzeltti: tek başına verilen requirements.txt için artık "bileşen bulunmadı" denmiyor. Bu okuyucu da bir insan değildi.

Çalışma betikleri adları yerel klasörde tutar, dışarı yalnız toplam yazar. Lütfen hedef listesi çıkarmak için kullanma.

## Önceki çalışma

[Gu ve arkadaşları (CCS 2026)](https://arxiv.org/abs/2606.30373) beş açık için uygulamaları Gradio sürümüne göre saydı ve 139.475 uygulama buldu; bu, inceledikleri yapay zekâ uygulamalarının %14,34 kadarı. Bunun yama benimsemeyi gösteren, sürüme
dayalı bir ölçü olduğunu, sömürülebilirlik garantisi olmadığını kendileri yazıyor. Biz bir sonraki adımı ekliyoruz: uygulama ayakta mı, koşullar sağlanıyor mu?
Kayıtlara göre o beş açığın ikisi Gradio projesinin iş akışı dosyalarıyla ilgili (CVE-2023-6572, CVE-2024-1540), biri GitHub veritabanından geri çekilmiş (CVE-2024-39236),
biri de paylaşım tüneliyle ilgili (CVE-2024-47867). Beşincisi, CVE-2024-1728, Spaces'te geçerli. Bu, o makalenin ölçtüğü şeyi, yani yamaların ne kadar geç benimsendiğini değiştirmez.

## Kaynak gösterme

> Yurtsevenler, F. E. (2026). *Spaces Yama Borcu: açık Gradio uygulamalarındaki sürüm uyarılarının kaçı gerçekten geçerli?* (sürüm 1.0.0). AltaySec. https://altaysec.com.tr/arastirmalar/spaces-yama-borcu

Kod Apache-2.0; tablolar, grafikler ve kurallar CC BY 4.0. Kaynaklar: [SOURCES.md](SOURCES.md). İletişim: info@altaysec.com.tr
