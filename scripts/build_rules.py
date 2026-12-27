"""Build spaces_patch_gap/rules.json from an OSV response plus the hand-written conditions below.

Official ranges and severities come from OSV / GitHub Advisory Database (CC BY 4.0).
The conditions and code ranges are ours. Each code range is a regex claim that
scripts/verify_code_ranges.py re-checks against every tagged Gradio release.
Usage: python scripts/build_rules.py osv_gradio.json
"""
import json
import sys
from pathlib import Path

FILE3 = ["File", "UploadButton", "Audio", "Video", "Model3D", "Timeseries"]
# condition kinds:
#   package  -> flaw is not in the installed package
#   os       -> needs a Windows or macOS host (Spaces run Linux containers)
#   local    -> needs a server on localhost or a share tunnel (not used on Spaces)
#   spaces   -> switched off inside Spaces by Gradio's own code
#   none     -> nothing beyond version and code presence
#   feature  -> a named component must be used
#   load     -> the app must proxy another Space; whether that Space is trustworthy is unknown
#   proxy    -> depends on how the hosting proxy treats request headers
#   operator -> harm happens later, on the owner's computer
#   multipart-> depends on which python-multipart was installed at build time
C = {
 "GHSA-rhq2-3vr9-6mcr": dict(kind="none", effect="file read", code=[None, "2.5.0"],
   en="Static file route could return files next to the app.", tr="Durağan dosya yolu uygulamanın yanındaki dosyaları verebiliyordu."),
 "GHSA-f8xq-q7px-wg8c": dict(kind="operator", effect="spreadsheet formula", code=[None, "2.8.11"],
   en="Harm only if the owner opens the flagged CSV in a spreadsheet program.", tr="Zarar ancak sahibi işaretlenen CSV'yi tablo programında açarsa oluşur."),
 "GHSA-gqvf-3hgp-5hxv": dict(kind="package", effect="project CI", code=None,
   en="The fix changes only a GitHub Actions workflow of the Gradio project. Nothing in the installed package.", tr="Düzeltme yalnız Gradio projesinin GitHub iş akışını değiştiriyor. Kurulan pakette karşılığı yok."),
 "GHSA-6qm2-wpxq-7qh2": dict(kind="none", effect="file read, outgoing request", code=["3.3.1", "4.11.0"],
   file="gradio/routes.py|gradio/utils.py", regex=r"if utils\.validate_url\(path|relative_to\(path_2\)\)\.startswith\(\"\.\.\"\)",
   effect_from={"file read": "3.33.0"}, effect_regex=r"relative_to\(path_2\)\)\.startswith\(\"\.\.\"\)",
   en="The /file route is always on. The advisory names Spaces explicitly. The file-read part exists from 3.33.0; older releases have only the outgoing-request part.",
   tr="/file yolu hep açık. Uyarı Spaces'i adıyla anıyor. Dosya okuma kısmı 3.33.0'dan itibaren var; daha eski sürümlerde yalnız dışarıya istek kısmı bulunur."),
 "GHSA-f3h9-8phc-6gvh": dict(kind="none", effect="file read", code=["4.0.0", "4.9.0"], legacy=dict(code=["3.3.1", "4.0.0"], any_of=FILE3),
   file="gradio/processing_utils.py", regex=r"def move_files_to_cache",
   en="Client-supplied path is copied to the cache. In 3.x only file-type components accept such a path.", tr="İstemcinin verdiği yol önbelleğe kopyalanır. 3.x'te böyle bir yolu yalnız dosya türü bileşenler kabul eder."),
 "GHSA-r364-m2j9-mf4h": dict(kind="none", effect="outgoing request", code=["3.45.2", "3.47.0"],
   file="gradio/routes.py|gradio/blocks.py|gradio/route_utils.py|gradio/processing_utils.py", regex=r"replica_url",
   en="The replica_urls list named in the advisory exists only in 3.45.2 to 3.46.x.", tr="Uyarıda adı geçen replica_urls listesi yalnız 3.45.2 ile 3.46.x arasında var."),
 "GHSA-g9cj-cfpp-4g2x": dict(kind="none", effect="file read", code=["3.47.0", "4.13.0"],
   file="gradio/routes.py", regex=r"getattr\(block, body\.fn_name\)",
   en="The /component_server route first appears in 3.47.0. The advisory names Spaces explicitly.", tr="/component_server yolu ilk kez 3.47.0'da var. Uyarı Spaces'i adıyla anıyor."),
 "GHSA-rvfh-h6c7-fc3c": dict(kind="os", effect="credential leak", code=None,
   en="Windows only.", tr="Yalnız Windows."),
 "GHSA-6v6g-j5fq-hpvw": dict(kind="feature", effect="file read", code=["4.0.0", "4.31.3"], any_of=["JSON"], flow=True,
   file="gradio/processing_utils.py", regex=r"def move_files_to_cache",
   en="Needs a JSON component and app code that returns visitor-controlled content to it. The second part cannot be read from files, so a match is unclear.", tr="JSON bileşeni ve ona ziyaretçinin belirlediği içeriği döndüren uygulama kodu gerekir. İkincisi dosyadan okunamaz, eşleşme belirsiz sayılır."),
 "GHSA-973g-55hp-3frw": dict(kind="none", effect="outgoing request", code=["4.0.0", "4.36.1"],
   file="gradio/processing_utils.py", regex=r"def save_url_to_cache",
   en="Any event input can carry a URL that the server downloads.", tr="Her olay girdisi, sunucunun indireceği bir adres taşıyabilir."),
 "GHSA-m842-4qm8-7gpq": dict(kind="none", effect="file read", code=["4.0.0", "4.19.2"], legacy=dict(code=["3.3.1", "4.0.0"], any_of=FILE3),
   file="gradio/processing_utils.py", regex=r"def move_files_to_cache",
   en="Client-supplied path is copied to the cache without an upload-folder check. The advisory names Spaces explicitly.", tr="İstemcinin verdiği yol, yükleme klasörü denetlenmeden önbelleğe kopyalanır. Uyarı Spaces'i adıyla anıyor."),
 "GHSA-3c67-5hwx-f6wx": dict(kind="local", effect="cross-origin request", code=["4.19.2", "4.44.0"],
   file="gradio/route_utils.py", regex=r"class CustomCORSMiddleware",
   en="Concerns Gradio servers running on localhost.", tr="Yerel bilgisayarda çalışan Gradio sunucularını ilgilendirir."),
 "GHSA-8c87-gvhj-xm8m": dict(kind="local", effect="share tunnel", code=None,
   en="Concerns the share=True tunnel. Gradio refuses or ignores share on Spaces.", tr="share=True tünelini ilgilendirir. Gradio, Spaces içinde paylaşımı reddeder ya da yok sayar."),
 "GHSA-xh2x-3mrm-fwqm": dict(kind="proxy", effect="race condition", code=["4.19.0", "5.0.0"],
   file="gradio/route_utils.py", regex=r"def update_root_in_config",
   en="Depends on whether the hosting proxy passes a forged host header. Not testable without sending requests.", tr="Barındırma vekilinin sahte host başlığını geçirip geçirmediğine bağlı. İstek atmadan sınanamaz."),
 "GHSA-279j-x4gx-hfrh": dict(kind="local", effect="share tunnel", code=None,
   en="Concerns the share=True tunnel. Gradio refuses or ignores share on Spaces.", tr="share=True tünelini ilgilendirir. Gradio, Spaces içinde paylaşımı reddeder ya da yok sayar."),
 "GHSA-j2jg-fq62-7c3h": dict(kind="os", effect="file read", code=None,
   en="Needs a case-insensitive file system (Windows, macOS).", tr="Büyük-küçük harf ayırmayan dosya sistemi gerekir (Windows, macOS)."),
 "GHSA-7xmc-vhjp-qv5q": dict(kind="feature", effect="denial of service", code=["4.0.0", "5.0.0"], any_of=["Dataframe"], flow=True,
   file="gradio/components/dataframe.py", regex=r"read_csv",
   en="read_csv is called only on what the app returns to a Dataframe. Needs app code that returns a visitor-controlled file path, so a match is unclear.", tr="read_csv yalnız uygulamanın Dataframe'e döndürdüğü değerde çağrılır. Ziyaretçinin belirlediği dosya yolunu döndüren kod gerekir, eşleşme belirsiz sayılır."),
 "GHSA-pgfv-gvc5-prfg": dict(kind="feature", effect="file emptied", code=["4.0.0", "5.0.0"], any_of=["Audio"], flow=True,
   file="gradio/processing_utils.py", regex=r"def audio_to_file",
   en="The audio format comes from the component settings in the app. Needs a way for a visitor to change them, so a match is unclear.", tr="Ses biçimi uygulamadaki bileşen ayarından gelir. Ziyaretçinin bunu değiştirebileceği bir yol gerekir, eşleşme belirsiz sayılır."),
 "GHSA-rvgh-pr46-x7gg": dict(kind="feature", effect="denial of service", code=["4.38.0", "5.0.0"], any_of=["DateTime"],
   file="gradio/components/datetime.py", regex=r"now_regex",
   en="Needs a DateTime component.", tr="DateTime bileşeni gerekir."),
 "GHSA-5cpq-9538-jm2j": dict(kind="multipart", effect="denial of service", code=["3.19.0", "5.8.0"],
   file="gradio/routes.py", regex=r"[\"']/upload[\"']",
   en="The flaw is in python-multipart before 0.0.18. Gradio 5.4 to 5.7 pins 0.0.12; 5.8 and later require 0.0.18. Older releases take whatever was current at build time.", tr="Kusur python-multipart'ın 0.0.18 öncesinde. Gradio 5.4-5.7, 0.0.12'ye sabitliyor; 5.8 ve sonrası en az 0.0.18 istiyor. Daha eskiler kurulum günündeki sürümü alıyor."),
 "GHSA-39mp-8hj3-5c49": dict(kind="os", effect="file read", code=None,
   en="Windows with Python 3.13 or later only.", tr="Yalnız Windows ve Python 3.13 üstü."),
 "GHSA-jmh7-g254-2cq9": dict(kind="load", effect="outgoing request", code=["3.18.0", "6.6.0"],
   file="gradio/routes.py", regex=r"/proxy=",
   en="Needs gr.load() of another Space that an attacker controls.", tr="Saldırganın yönettiği başka bir Space'in gr.load() ile yüklenmesi gerekir."),
 "GHSA-7hp7-4p35-3cx2": dict(kind="load", effect="session fixation", code=["3.18.0", "6.15.0"],
   file="gradio/routes.py", regex=r"^client = httpx\.AsyncClient\(",
   en="Needs proxying of other Spaces, one of them hostile.", tr="Biri kötü niyetli olmak üzere başka Space'lerin vekil üzerinden geçirilmesi gerekir."),
 "GHSA-j36p-7w88-g82j": dict(kind="feature", effect="file read", code=["3.47.0", "6.16.0"], any_of=["FileExplorer"],
   file="gradio/components/file_explorer.py", regex=r"os\.path\.normpath\(os\.path\.join\(|def preprocess",
   en="Needs a FileExplorer component.", tr="FileExplorer bileşeni gerekir."),
 "GHSA-4cx6-qfwr-9vfq": dict(kind="spaces", effect="token misuse", code=["6.27.0", "6.32.0"],
   file="gradio/history.py", regex=r"_get_locally_saved_hf_token",
   en="Uses the owner's locally saved token. The token lookup returns nothing when running inside a Space.", tr="Sahibinin yerelde kayıtlı jetonunu kullanır. Jeton arama işlevi Space içinde boş döner."),
}
EXTRA = {
 "GHSA-3qqg-pgqq-3695": dict(kind="none", effect="file read", code=["3.3.1", "3.34.0"], legacy=None,
   file="gradio/routes.py", regex=r"if utils\.validate_url\(path",
   en="Rated moderate, so outside the main count. Reported as a sensitivity row.", tr="Orta düzey sayıldığı için ana sayımın dışında. Duyarlılık satırı olarak verilir."),
}
SOURCE = "https://github.com/gradio-app/gradio"


def main(path):
    vulns = {v["id"]: v for v in json.load(open(path))["vulns"]}
    high = {i for i, v in vulns.items() if i.startswith("GHSA") and not v.get("withdrawn")
            and v["database_specific"].get("severity") in ("HIGH", "CRITICAL")}
    missing, stale = high - set(C), set(C) - high
    if missing or stale:
        sys.exit(f"rule table out of date. new advisories: {sorted(missing)}; gone: {sorted(stale)}")
    out = []
    for scope, table in (("main", C), ("sensitivity", EXTRA)):
        for gid, c in table.items():
            v = vulns[gid]
            ranges = [r for a in v["affected"] if a["package"]["name"] == "gradio" for r in a["ranges"] if r["type"] == "ECOSYSTEM"]
            assert len(ranges) == 1, gid
            ev = {k: w for e in ranges[0]["events"] for k, w in e.items()}
            advisory = next((r["url"] for r in v["references"] if "/security/advisories/GHSA" in r["url"]), None)
            row = dict(ghsa=gid, cve=next((a for a in v["aliases"] if a.startswith("CVE")), None),
                       severity=v["database_specific"]["severity"], published=v["published"][:10], scope=scope,
                       official=dict(introduced=ev["introduced"], fixed=ev.get("fixed"), last_affected=ev.get("last_affected")),
                       advisory=f"https://github.com/advisories/{gid}", project_advisory=advisory,
                       fix=[r["url"] for r in v["references"] if "/commit/" in r["url"] or "/pull/" in r["url"]][:3])
            row.update(c)
            out.append(row)
    out.sort(key=lambda r: (r["scope"], r["published"], r["ghsa"]))
    dst = Path(__file__).resolve().parent.parent / "spaces_patch_gap" / "rules.json"
    dst.write_text(json.dumps(dict(package="gradio", source="OSV and GitHub Advisory Database, CC BY 4.0", rules=out), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(len(out), "rules written")


if __name__ == "__main__":
    main(sys.argv[1])
