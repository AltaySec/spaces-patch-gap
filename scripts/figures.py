"""Step 5: draw the figures from data/ (English and Turkish, PNG and SVG).

Usage: python scripts/figures.py DATADIR FIGDIR
"""
import csv
import json
import math
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK, SOFT, GRID, MUTED, HOT, PAPER = "#1b1c20", "#5d606a", "#e4e4e8", "#b9bcc5", "#c21f32", "#ffffff"
plt.rcParams.update({"font.family": ["Helvetica Neue", "Arial", "DejaVu Sans"], "font.size": 11, "text.color": INK, "axes.edgecolor": GRID, "axes.labelcolor": SOFT,
                     "xtick.color": SOFT, "ytick.color": INK, "figure.facecolor": PAPER, "axes.facecolor": PAPER, "svg.hashsalt": "spaces-patch-gap"})
T = {
    "en": dict(
        f1="Of all public Gradio apps on Hugging Face Spaces", steps=["Version is in the range of a\nhigh or critical advisory", "... and the app is up\n(running or asleep)", "... and at least one advisory\napplies or is unclear", "... and at least one advisory\nclearly applies"],
        f1x="share of apps, %", f2="Why a version alarm does not hold", f2s="Share of all alarms on apps that are up (sample). One alarm is one app and one advisory.",
        f3="Every group below is flagged. Few releases carry the risk.", f3s="Apps that are up, by Gradio release. Line: 95% interval of the red part.", leg=("At least one advisory clearly applies", "Unclear from files alone"),
        src="Source: AltaySec, Spaces Patch Gap. Snapshot 27-28 December 2026. CC BY 4.0"),
    "tr": dict(
        f1="Hugging Face Spaces'teki açık Gradio uygulamalarının", steps=["Sürümü yüksek ya da kritik\nbir açığın aralığında", "... ve uygulama ayakta\n(çalışıyor ya da uyuyor)", "... ve en az bir açık\ngeçerli ya da belirsiz", "... ve en az bir açık\naçıkça geçerli"],
        f1x="uygulamaların payı, %", f2="Sürüm uyarısı neden boşa çıkıyor?", f2s="Ayaktaki uygulamalardaki tüm uyarıların payı (örneklem). Bir uyarı = bir uygulama ve bir açık.",
        f3="Aşağıdaki her grup işaretli. Riski az sayıda sürüm taşıyor.", f3s="Ayaktaki uygulamalar, Gradio sürümüne göre. Çizgi: kırmızı bölümün %95 aralığı.", leg=("En az bir açık açıkça geçerli", "Yalnız dosyalardan belirsiz"),
        src="Kaynak: AltaySec, Spaces Yama Borcu. Anlık görüntü 27-28 Aralık 2026. CC BY 4.0"),
}
REASON = {
    "conditions_met": ("Applies: all stated conditions met", "Geçerli: yazılı koşulların hepsi var"),
    "code_absent": ("Affected code is not in that release", "İlgili kod o sürümde yok"),
    "component_absent": ("Affected component is not used", "İlgili bileşen kullanılmıyor"),
    "other_operating_system": ("Needs Windows or macOS", "Windows ya da macOS gerekiyor"),
    "local_or_share_only": ("Needs localhost or a share tunnel", "Yerel sunucu ya da paylaşım tüneli gerekiyor"),
    "no_space_loaded": ("App loads no other Space", "Uygulama başka Space yüklemiyor"),
    "not_in_package": ("Flaw is not in the installed package", "Kusur kurulan pakette değil"),
    "disabled_on_spaces": ("Switched off inside Spaces", "Spaces içinde kapalı"),
    "patched_dependency": ("Dependency already fixed", "Bağımlılık zaten düzeltilmiş"),
    "unclear": ("Unclear from files alone", "Yalnız dosyalardan belirsiz"),
}


def num(x, lang, d=1):
    s = f"{x:.{d}f}"
    return s + "%" if lang == "en" else "%" + s.replace(".", ",")


def frame(ax, title, sub=None):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)
    ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.figure.text(0.02, 0.95, title, fontsize=15, fontweight="bold", va="top")
    if sub:
        ax.figure.text(0.02, 0.875, sub, fontsize=10, color=SOFT, va="top")


def save(fig, out, name, lang):
    fig.text(0.02, 0.02, T[lang]["src"], fontsize=8.5, color=SOFT)
    for ext in ("png", "svg"):
        fig.savefig(out / f"{name}-{lang}.{ext}", dpi=170, metadata={"Date": None} if ext == "svg" else {"Software": None})
    plt.close(fig)


def main(data, out):
    out.mkdir(parents=True, exist_ok=True)
    S = json.loads((data / "summary.json").read_text())
    rows = list(csv.DictReader((data / "alarm_reasons.csv").open()))
    lines = [r for r in csv.DictReader((data / "by_version_line.csv").open()) if r["sampled"].isdigit() and int(r["sampled"]) >= 100]
    for i, lang in enumerate(("en", "tr")):
        t = T[lang]
        vals = [S["layer1_version_only"]["pct"], S["layer2_up"]["pct"], S["layer3_applies_or_unclear"]["of_all_pct"], S["layer3_applies"]["of_all_pct"]]
        fig, ax = plt.subplots(figsize=(9, 4.6))
        fig.subplots_adjust(left=0.30, right=0.93, top=0.84, bottom=0.17)
        ax.barh(range(4), vals, color=[MUTED, MUTED, MUTED, HOT], height=0.52)
        ax.set_yticks(range(4), t["steps"])
        ax.invert_yaxis()
        ax.set_xlim(0, 106)
        ax.set_xticks([0, 20, 40, 60, 80])
        ax.set_xlabel(t["f1x"])
        for y, v in enumerate(vals):
            ax.text(v + 1.2, y, num(v, lang), va="center", fontweight="bold", fontsize=13)
        frame(ax, t["f1"])
        save(fig, out, "1-from-flagged-to-applies", lang)

        agg = {}
        for r in rows:
            k = "conditions_met" if r["verdict"] == "applies" else "unclear" if r["verdict"] in ("unclear", "mixed") else r["reason"]
            agg[k] = agg.get(k, 0) + float(r["pct_of_alarms"])
        items = sorted(agg.items(), key=lambda x: -x[1])
        fig, ax = plt.subplots(figsize=(9, 5.4))
        fig.subplots_adjust(left=0.37, right=0.93, top=0.80, bottom=0.12)
        ax.barh(range(len(items)), [v for _, v in items], color=[HOT if k == "conditions_met" else MUTED for k, _ in items], height=0.6)
        ax.set_yticks(range(len(items)), [REASON[k][i] for k, _ in items])
        ax.invert_yaxis()
        ax.set_xlim(0, max(v for _, v in items) * 1.15)
        for y, (_, v) in enumerate(items):
            ax.text(v + 0.3, y, num(v, lang), va="center")
        frame(ax, t["f2"], t["f2s"])
        save(fig, out, "2-why-alarms-fail", lang)

        fig, ax = plt.subplots(figsize=(9, 5.4))
        fig.subplots_adjust(left=0.16, right=0.95, top=0.755, bottom=0.155)
        for y, r in enumerate(lines):
            up = float(r["flagged_and_up_pct"])
            q = 100 * float(r["unclear_pct_of_group"] or 0) / up
            p = 100 * float(r["applies_pct_of_group"] or 0) / up
            ax.barh(y, p, color=HOT, height=0.55, label=t["leg"][0] if y == 0 else None)
            ax.barh(y, q, left=p, color=MUTED, height=0.55, edgecolor=PAPER, lw=1.5, label=t["leg"][1] if y == 0 else None)
            if p:
                ax.plot([100 * float(r[k]) / up for k in ("applies_low", "applies_high")], [y, y], color=INK, lw=1.2)
            top = 100 * 10 / int(r["sampled"])
            if r["applies_or_unclear_high"]:
                top = min(top, 100 * float(r["applies_or_unclear_high"]) / up)
            small = num(math.ceil(top) if top >= 1 else math.ceil(top * 10) / 10, lang, 0 if top >= 1 else 1)
            under = f"applies: under {small}" if lang == "en" else f"geçerli: {small} altı"
            if p:
                ax.text(1.5, y - 0.02, num(p, lang, 0), va="center", fontweight="bold", color=PAPER, fontsize=10.5)
            else:
                ax.text(1.5 if q > 60 else q + 1.5, y, under, va="center", color=INK if q > 60 else SOFT)
        ax.set_yticks(range(len(lines)), [r["version_line"] for r in lines])
        ax.set_ylim(len(lines) - 0.4, -0.6)
        fig.legend(loc="upper left", bbox_to_anchor=(0.012, 0.845), ncol=2, frameon=False, fontsize=10)
        ax.set_xlim(0, 104)
        ax.set_xticks([0, 25, 50, 75, 100])
        ax.set_xlabel("share of flagged apps that are up, %" if lang == "en" else "ayaktaki işaretli uygulamaların payı, %")
        frame(ax, t["f3"], t["f3s"])
        save(fig, out, "3-by-release", lang)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
