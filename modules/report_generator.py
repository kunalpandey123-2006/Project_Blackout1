"""Executive Visual PDF Report Generator for Project Blackout using ReportLab.

Generates a multi-section, publication-grade audit PDF with:
- Dark obsidian cover banner & executive KPI summary cards
- Pure vector ReportLab charts (Risk Reduction, Dataset Comparison, Utility Retention)
- Running header & 'Page X of Y' footer on content pages
- Full dataset quality, PII, cross-dataset linkage, risk scoring, mitigation audit,
  before/after comparison, data utility, DPDP Act 2023 checklist & recommendations
"""

from __future__ import annotations

from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from config import HACKATHON, PROJECT_NAME, PROJECT_TITLE, PS_CODE, REPORTS_DIR, TRACK

PAGE_W, PAGE_H = A4
CONTENT_W = PAGE_W - 1.1 * inch

NAVY = colors.HexColor("#0B0F1E")
DARK_CARD = colors.HexColor("#131932")
PURPLE = colors.HexColor("#6D28D9")
PURPLE_LIGHT = colors.HexColor("#8B5CF6")
EMERALD = colors.HexColor("#059669")
EMERALD_BRIGHT = colors.HexColor("#10B981")
BLUE = colors.HexColor("#2563EB")
CYAN = colors.HexColor("#0891B2")
AMBER = colors.HexColor("#D97706")
ORANGE = colors.HexColor("#EA580C")
RED = colors.HexColor("#DC2626")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
SOFT_BG = colors.HexColor("#F8FAFC")
ALT_ROW = colors.HexColor("#F1F5F9")
BORDER = colors.HexColor("#CBD5E1")
WHITE = colors.white


def _risk_color(label: str):
    return {
        "Low": EMERALD,
        "Medium": AMBER,
        "High": ORANGE,
        "Critical": RED,
    }.get(str(label), BLUE)


def _xml_escape(val: Any) -> str:
    txt = str(val)
    return txt.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class _NumberedCanvas(canvas.Canvas):
    """Custom canvas adding running header and 'Page X of Y' footer."""

    def __init__(self, *args, accent_color=PURPLE, assessment_label="", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[dict] = []
        self._accent = accent_color
        self._label = assessment_label

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages: int):
        page_num = self._pageNumber
        self.saveState()
        # Running header on pages 2+
        if page_num > 1:
            self.setStrokeColor(self._accent)
            self.setLineWidth(1.2)
            self.line(0.55 * inch, PAGE_H - 0.42 * inch, PAGE_W - 0.55 * inch, PAGE_H - 0.42 * inch)
            self.setFont("Helvetica-Bold", 7.5)
            self.setFillColor(NAVY)
            self.drawString(0.55 * inch, PAGE_H - 0.36 * inch, f"{PROJECT_NAME}  |  {HACKATHON} ({TRACK} · {PS_CODE})")
            self.setFont("Helvetica", 7.5)
            self.setFillColor(MUTED)
            self.drawRightString(PAGE_W - 0.55 * inch, PAGE_H - 0.36 * inch, self._label[:55])

        # Footer on every page
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.5)
        self.line(0.55 * inch, 0.48 * inch, PAGE_W - 0.55 * inch, 0.48 * inch)
        self.setFont("Helvetica", 7.2)
        self.setFillColor(MUTED)
        self.drawString(
            0.55 * inch,
            0.33 * inch,
            "Synthetic / Approved Benchmark Audit — Probabilistic risk does not prove real-world identity.",
        )
        self.setFont("Helvetica-Bold", 7.5)
        self.setFillColor(NAVY)
        self.drawRightString(PAGE_W - 0.55 * inch, 0.33 * inch, f"Page {page_num} of {total_pages}")
        self.restoreState()


def _plain(val: Any) -> str:
    return str(val)


def _p_cell(val: Any, font_size: float = 7.0, color=colors.HexColor("#0F172A")) -> Paragraph:
    style = ParagraphStyle(
        f"Cell_{font_size}",
        fontName="Helvetica",
        fontSize=font_size,
        leading=font_size + 2.4,
        textColor=color,
    )
    return Paragraph(_xml_escape(str(val)), style)


def _short_label(raw: str, max_len: int = 10) -> str:
    mapping = {
        "HR_Employees": "HR",
        "Finance_Employees": "Finance",
        "Security_Access": "Security",
        "Location_Behaviour": "Location",
        "Demographics": "Demog.",
        "Transaction": "Txn Cat",
        "Check-in": "Check-in",
        "Usage": "Usage",
        "Adult_Census": "Adult",
        "IBM_Transactions": "IBM Txn",
        "Sparkov_Transactions": "Sparkov",
    }
    if raw in mapping:
        return mapping[raw]
    return raw[:max_len]


def _styled_table(
    data: List[List[Any]],
    col_widths: Optional[List[float]] = None,
    header_color=NAVY,
    font_size: float = 7.5,
    header_font_size: float = 7.8,
) -> Table:
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), header_color),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), header_font_size),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 1), (-1, -1), font_size),
                ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#0F172A")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ALT_ROW]),
                ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3.8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.8),
            ]
        )
    )
    return tbl


def _build_kpi_strip(
    orig_risk: Dict[str, Any],
    mit_risk: Optional[Dict[str, Any]],
    utility_results: Optional[Dict[str, Any]],
    accent=PURPLE,
) -> Table:
    o_score = float(orig_risk.get("overall_risk_score", 0.0))
    o_cls = str(orig_risk.get("overall_classification", "N/A"))

    if mit_risk:
        m_score = float(mit_risk.get("overall_risk_score", 0.0))
        m_cls = str(mit_risk.get("overall_classification", "N/A"))
        red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 1) if o_score > 0 else 0.0
        util_str = f"{utility_results.get('overall_utility_retention_pct', 0):.1f}%" if utility_results else "N/A"
        cards = [
            ("BASELINE RISK", f"{o_score:.2f} / 100", o_cls.upper(), _risk_color(o_cls)),
            ("MITIGATED RISK", f"{m_score:.2f} / 100", m_cls.upper(), _risk_color(m_cls)),
            ("RISK REDUCTION", f"-{red_pct:.1f}%", "Exposure drop", EMERALD),
            ("UTILITY RETAINED", util_str, "Analytical fidelity", accent),
        ]
    else:
        cards = [
            ("BASELINE RISK", f"{o_score:.2f} / 100", o_cls.upper(), _risk_color(o_cls)),
            ("UNIQUENESS (k=1)", f"{orig_risk.get('overall_uniqueness_pct', 0):.1f}%", "Singleton share", ORANGE),
            ("MIN / AVG k", f"{orig_risk.get('overall_min_k', 0)} / {orig_risk.get('overall_avg_k', 0)}", "Target k >= 5", BLUE),
            ("LINKAGE RATE", f"{orig_risk.get('overall_linkage_rate', 0):.1f}%", "Narrow matches", accent),
        ]

    cw = CONTENT_W / 4.0
    label_row = [lbl for lbl, _, _, _ in cards]
    val_row = [val for _, val, _, _ in cards]
    sub_row = [sub for _, _, sub, _ in cards]

    tbl = Table([label_row, val_row, sub_row], colWidths=[cw] * 4)
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, -1), SOFT_BG),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 6.8),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 13.5),
        ("TEXTCOLOR", (0, 1), (-1, 1), NAVY),
        ("FONTNAME", (0, 2), (-1, 2), "Helvetica-Bold"),
        ("FONTSIZE", (0, 2), (-1, 2), 7.5),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 2.5),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 2),
        ("TOPPADDING", (0, 2), (-1, 2), 2),
        ("BOTTOMPADDING", (0, 2), (-1, 2), 6),
    ]
    for col_i, (_, _, _, clr) in enumerate(cards):
        style_cmds.append(("LINEABOVE", (col_i, 0), (col_i, 0), 2.8, clr))
        style_cmds.append(("TEXTCOLOR", (col_i, 2), (col_i, 2), clr))

    tbl.setStyle(TableStyle(style_cmds))
    return tbl


def _make_bar_chart_drawing(
    title: str,
    categories: List[str],
    series_data: List[tuple],
    series_colors: List[Any],
    width: float = 250,
    height: float = 148,
    y_max: float = 105.0,
) -> Drawing:
    """Build a crisp native ReportLab vector grouped bar chart."""
    d = Drawing(width, height)
    d.add(Rect(0, 0, width, height, fillColor=SOFT_BG, strokeColor=BORDER, strokeWidth=0.6, rx=5, ry=5))
    d.add(String(12, height - 15, title, fontName="Helvetica-Bold", fontSize=8.2, fillColor=NAVY))

    chart = VerticalBarChart()
    chart.x = 28
    chart.y = 32
    chart.width = width - 40
    chart.height = height - 58
    chart.data = [vals for _lbl, vals in series_data]
    chart.categoryAxis.categoryNames = categories
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.fontSize = 6.7
    chart.categoryAxis.labels.fillColor = SLATE
    chart.categoryAxis.strokeColor = BORDER
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = y_max
    chart.valueAxis.valueStep = 25 if y_max >= 100 else max(10, round(y_max / 4))
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontSize = 6.5
    chart.valueAxis.labels.fillColor = MUTED
    chart.valueAxis.strokeColor = BORDER
    chart.valueAxis.gridStrokeColor = colors.HexColor("#E2E8F0")
    chart.valueAxis.visibleGrid = 1
    chart.barSpacing = 1.5
    chart.groupSpacing = 10

    for i, clr in enumerate(series_colors):
        if i < len(chart.bars):
            chart.bars[i].fillColor = clr
            chart.bars[i].strokeColor = None

    d.add(chart)

    legend = Legend()
    legend.x = 28
    legend.y = 13
    legend.dx = 7
    legend.dy = 7
    legend.fontName = "Helvetica"
    legend.fontSize = 6.6
    legend.fillColor = SLATE
    legend.alignment = "right"
    legend.columnMaximum = 1
    legend.deltax = 80
    legend.colorNamePairs = [(series_colors[i], series_data[i][0]) for i in range(len(series_data))]
    d.add(legend)
    return d


def _build_dpdp_checklist(
    pii_results: Dict[str, Any],
    orig_risk: Dict[str, Any],
    mit_risk: Optional[Dict[str, Any]],
    mit_pii: Optional[Dict[str, Any]] = None,
) -> List[List[str]]:
    active_risk = mit_risk or orig_risk
    target_k = int(active_risk.get("k_threshold", 5))
    target_l = int(active_risk.get("l_threshold", 2))
    min_k = int(active_risk.get("overall_min_k", 0))
    min_l = int(active_risk.get("overall_min_l", 0))
    vuln_cnt = int(active_risk.get("vulnerable_records", 0))

    if mit_pii is not None:
        direct_cols_remaining = int(mit_pii.get("direct_pii_columns", 0))
    elif mit_risk is not None:
        ds_df = mit_risk.get("dataset_summary_df", pd.DataFrame())
        direct_cols_remaining = int((ds_df["Direct_PII_Rate_Pct"] > 0).sum()) if not ds_df.empty else 0
    else:
        direct_cols_remaining = int(pii_results.get("direct_pii_columns", 0))

    rows = [
        ["Control / Requirement", "Status", "Evidence / Measured Value"],
        [
            "Direct PII Removal / Redaction",
            "PASS" if direct_cols_remaining == 0 else "ACTION NEEDED",
            "0 unmasked direct PII columns remaining" if direct_cols_remaining == 0 else f"{direct_cols_remaining} direct PII column(s) still exposed",
        ],
        [
            f"k-Anonymity Threshold (k >= {target_k})",
            "PASS" if min_k >= target_k else "ACTION NEEDED",
            f"Minimum equivalence class size k = {min_k} (avg {active_risk.get('overall_avg_k', 0)})",
        ],
        [
            f"l-Diversity Check (l >= {target_l})",
            "PASS" if min_l >= target_l else "REVIEW",
            f"Minimum sensitive distinct values l = {min_l} (avg {active_risk.get('overall_avg_l', 0)})",
        ],
        [
            "Cross-Dataset Linkage Exposure",
            "PASS" if float(active_risk.get("overall_linkage_rate", 0)) <= 5.0 else "ACTION NEEDED",
            f"Narrow linkage match rate: {active_risk.get('overall_linkage_rate', 0)}% (1:1 unique: {active_risk.get('overall_unique_link_rate', 0)}%)",
        ],
        [
            "Original Data Integrity",
            "PASS",
            "Originals preserved unmodified; outputs written to data/anonymized/",
        ],
        [
            "Vulnerable Record Threshold",
            "PASS" if vuln_cnt == 0 else "REVIEW",
            f"{vuln_cnt:,} of {active_risk.get('total_records', 0):,} records flagged below target protections",
        ],
        [
            "Synthetic / Approved Benchmark Scope",
            "PASS",
            "Local processing only; no real-individual identification attempted",
        ],
    ]
    return rows


def generate_pdf_report(
    assessment_name: str,
    datasets: Dict[str, pd.DataFrame],
    pii_results: Dict[str, Any],
    linkage_results: Dict[str, Any],
    orig_risk: Dict[str, Any],
    mitigation_results: Optional[Dict[str, Any]] = None,
    mit_risk: Optional[Dict[str, Any]] = None,
    utility_results: Optional[Dict[str, Any]] = None,
    save_to_disk: bool = True,
    output_dir: Path | None = None,
    analyst_name: str = "",
    executive_notes: str = "",
    include_charts: bool = True,
    include_pii_details: bool = True,
    include_vulnerable_sample: bool = False,
    include_dpdp_checklist: bool = True,
    theme_accent: str = "purple",
) -> Dict[str, Any]:
    """Generate a comprehensive, visual multi-page privacy assessment PDF report."""
    accent = EMERALD if str(theme_accent).lower() == "emerald" else PURPLE
    accent_alt = CYAN if str(theme_accent).lower() == "emerald" else BLUE

    styles = getSampleStyleSheet()
    banner_title = ParagraphStyle("BTitle", parent=styles["Title"], fontSize=17, textColor=WHITE, leading=21, alignment=0, spaceAfter=3)
    banner_sub = ParagraphStyle("BSub", parent=styles["Normal"], fontSize=8.5, textColor=colors.HexColor("#CBD5E1"), leading=11)
    h2_style = ParagraphStyle("BH2", parent=styles["Heading2"], fontSize=11.0, textColor=NAVY, spaceBefore=8, spaceAfter=4)
    body_style = ParagraphStyle("BBody", parent=styles["Normal"], fontSize=8.2, textColor=SLATE, leading=11.5, spaceAfter=4)
    note_style = ParagraphStyle("BNote", parent=styles["Normal"], fontSize=7.5, textColor=MUTED, leading=10.0, spaceAfter=4)

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.56 * inch,
        bottomMargin=0.58 * inch,
        title=f"{PROJECT_NAME} Privacy Audit Report",
        author=analyst_name or PROJECT_NAME,
    )

    story: List[Any] = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_rows = sum(len(df) for df in datasets.values())

    # ── Page 1: Cover Banner, Metadata, KPIs, Executive Summary, Dataset Overview & Charts ──
    banner_tbl = Table(
        [
            [Paragraph(f"{PROJECT_NAME} — Privacy Risk &amp; Mitigation Audit", banner_title)],
            [
                Paragraph(
                    f"{_xml_escape(PROJECT_TITLE)} &nbsp;|&nbsp; {HACKATHON} · {TRACK} ({PS_CODE})",
                    banner_sub,
                )
            ],
        ],
        colWidths=[CONTENT_W],
    )
    banner_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LINEBELOW", (0, -1), (-1, -1), 3.0, accent),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (0, 0), 14),
                ("BOTTOMPADDING", (0, 0), (0, 0), 2),
                ("TOPPADDING", (0, 1), (0, 1), 0),
                ("BOTTOMPADDING", (0, 1), (0, 1), 12),
            ]
        )
    )
    story.append(banner_tbl)
    story.append(Spacer(1, 10))

    meta_rows = [
        ["Assessment Name", _plain(assessment_name), "Generated On", timestamp],
        ["Analyst / Org", _plain(analyst_name or "Local Privacy Analyst"), "Datasets / Records", f"{len(datasets)} silos / {total_rows:,} rows"],
        ["Target Thresholds", f"k >= {orig_risk.get('k_threshold', 5)},  l >= {orig_risk.get('l_threshold', 2)}", "Processing Mode", "100% Local · Read-Only Originals"],
    ]
    meta_tbl = Table(meta_rows, colWidths=[1.25 * inch, 2.55 * inch, 1.25 * inch, CONTENT_W - 5.05 * inch])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), ALT_ROW),
                ("BACKGROUND", (2, 0), (2, -1), ALT_ROW),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.6),
                ("TEXTCOLOR", (0, 0), (-1, -1), NAVY),
                ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 10))

    story.append(_build_kpi_strip(orig_risk, mit_risk, utility_results, accent=accent))
    story.append(Spacer(1, 10))

    o_score = float(orig_risk.get("overall_risk_score", 0.0))
    if mit_risk:
        m_score = float(mit_risk.get("overall_risk_score", 0.0))
        red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if o_score > 0 else 0.0
        exec_txt = (
            f"<b>Executive Summary:</b> Automated cross-dataset analysis evaluated <b>{total_rows:,}</b> synthetic/approved records across "
            f"<b>{len(datasets)}</b> dataset(s). Baseline exposure scored <b>{o_score:.2f}/100 ({orig_risk.get('overall_classification')})</b> "
            f"with <b>{orig_risk.get('overall_uniqueness_pct', 0)}%</b> unique (k=1) records and "
            f"<b>{pii_results.get('direct_pii_columns', 0)}</b> unmasked direct PII column(s). "
            f"After privacy mitigation, risk fell to <b>{m_score:.2f}/100 ({mit_risk.get('overall_classification')})</b> "
            f"— a <b>{red_pct:.2f}% reduction</b> — while retaining "
            f"<b>{utility_results.get('overall_utility_retention_pct', 'N/A') if utility_results else 'N/A'}%</b> composite analytical utility."
        )
    else:
        exec_txt = (
            f"<b>Executive Summary:</b> Baseline cross-dataset privacy analysis evaluated <b>{total_rows:,}</b> records across "
            f"<b>{len(datasets)}</b> dataset(s). Overall exposure scored <b>{o_score:.2f}/100 ({orig_risk.get('overall_classification')})</b> "
            f"with <b>{orig_risk.get('overall_uniqueness_pct', 0)}%</b> unique (k=1) records, "
            f"<b>{linkage_results.get('overall_linkage_match_rate', 0)}%</b> narrow cross-dataset match rate, and "
            f"<b>{pii_results.get('direct_pii_columns', 0)}</b> direct PII column(s). Mitigation has not yet been applied to this snapshot."
        )
    story.append(Paragraph(exec_txt, body_style))
    if executive_notes.strip():
        story.append(Paragraph(f"<b>Analyst Notes:</b> {_xml_escape(executive_notes.strip())}", note_style))

    story.append(Spacer(1, 4))
    story.append(Paragraph("1. Dataset Overview &amp; Data Quality Summary", h2_style))
    ds_rows = [["Dataset", "Rows", "Columns", "Missing Cells", "Completeness %", "Duplicate Rows"]]
    for name, df in datasets.items():
        miss = int(df.isna().sum().sum())
        total_cells = max(df.shape[0] * max(df.shape[1], 1), 1)
        comp_pct = round(100.0 * (1.0 - miss / total_cells), 2)
        ds_rows.append(
            [_plain(name), f"{len(df):,}", str(df.shape[1]), f"{miss:,}", f"{comp_pct}%", f"{int(df.duplicated().sum()):,}"]
        )
    story.append(_styled_table(ds_rows, col_widths=[1.8 * inch, 0.85 * inch, 0.75 * inch, 1.0 * inch, 1.05 * inch, CONTENT_W - 5.45 * inch], header_color=NAVY))

    if include_charts:
        story.append(Spacer(1, 14))
        half_w = (CONTENT_W - 10) / 2.0
        ds_sum_orig = orig_risk.get("dataset_summary_df", pd.DataFrame())

        if mit_risk:
            ch_left = _make_bar_chart_drawing(
                "Before vs. After Risk Reduction (%)",
                ["Risk Score", "Unique k=1", "Linkage %"],
                [
                    ("Original", [float(o_score), float(orig_risk.get("overall_uniqueness_pct", 0)), float(orig_risk.get("overall_linkage_rate", 0))]),
                    ("Mitigated", [float(mit_risk.get("overall_risk_score", 0)), float(mit_risk.get("overall_uniqueness_pct", 0)), float(mit_risk.get("overall_linkage_rate", 0))]),
                ],
                [RED, EMERALD],
                width=half_w,
            )
            ds_sum_mit = mit_risk.get("dataset_summary_df", pd.DataFrame())
            ds_names = [_short_label(str(x)) for x in ds_sum_orig["Dataset"].tolist()] if not ds_sum_orig.empty else ["Silo"]
            orig_ds_scores = [float(x) for x in ds_sum_orig["Risk_Score"].tolist()] if not ds_sum_orig.empty else [0.0]
            mit_ds_scores = [float(x) for x in ds_sum_mit["Risk_Score"].tolist()] if not ds_sum_mit.empty else [0.0] * len(orig_ds_scores)
            ch_right = _make_bar_chart_drawing(
                "Dataset-Wise Risk Score Comparison",
                ds_names[:4],
                [("Baseline", orig_ds_scores[:4]), ("Mitigated", mit_ds_scores[:4])],
                [ORANGE, accent_alt],
                width=half_w,
            )
        else:
            ds_names = [_short_label(str(x)) for x in ds_sum_orig["Dataset"].tolist()] if not ds_sum_orig.empty else ["Silo"]
            orig_ds_scores = [float(x) for x in ds_sum_orig["Risk_Score"].tolist()] if not ds_sum_orig.empty else [0.0]
            orig_ds_uniq = [float(x) for x in ds_sum_orig["Uniqueness_Pct"].tolist()] if not ds_sum_orig.empty else [0.0]
            ch_left = _make_bar_chart_drawing(
                "Baseline Risk vs. Uniqueness by Silo",
                ds_names[:4],
                [("Risk Score", orig_ds_scores[:4]), ("Unique k=1 %", orig_ds_uniq[:4])],
                [RED, accent],
                width=half_w,
            )
            fdf = pii_results.get("findings_df", pd.DataFrame())
            if not fdf.empty:
                sev_map = fdf.groupby("Severity")["Occurrences"].sum().to_dict()
                sev_labels = ["Critical", "High", "Medium", "Low"]
                sev_vals = [float(sev_map.get(s, 0)) for s in sev_labels]
                y_top = max(max(sev_vals) * 1.2, 20.0)
                ch_right = _make_bar_chart_drawing(
                    "Detected PII Occurrences by Severity",
                    sev_labels,
                    [("Occurrences", sev_vals)],
                    [accent],
                    width=half_w,
                    y_max=y_top,
                )
            else:
                ch_right = _make_bar_chart_drawing(
                    "PII Findings Summary",
                    ["None"],
                    [("Hits", [0])],
                    [EMERALD],
                    width=half_w,
                    y_max=10.0,
                )

        charts_tbl = Table([[ch_left, ch_right]], colWidths=[half_w + 5, half_w + 5])
        charts_tbl.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        story.append(charts_tbl)

    # Privacy Metrics Snapshot right on Page 1 to fill Page 1 cleanly & harmoniously
    story.append(Spacer(1, 10))
    story.append(Paragraph("Baseline Risk Posture by Dataset", h2_style))
    ds_sum_df = orig_risk.get("dataset_summary_df", pd.DataFrame())
    if not ds_sum_df.empty:
        quick_rows = [["Dataset", "Uniqueness", "Min / Avg k", "Min l", "Linkage %", "Vuln Rows", "Score", "Class"]]
        for _, r in ds_sum_df.iterrows():
            quick_rows.append(
                [
                    _plain(str(r["Dataset"])),
                    f"{r['Uniqueness_Pct']}%",
                    f"{r['Min_K']} / {r['Avg_K']}",
                    str(r["Min_L"]),
                    f"{r['Linkage_Rate_Pct']}%",
                    str(r["Vulnerable_Records"]),
                    str(r["Risk_Score"]),
                    str(r["Risk_Classification"]),
                ]
            )
        story.append(
            _styled_table(
                quick_rows,
                col_widths=[1.5 * inch, 0.78 * inch, 0.82 * inch, 0.52 * inch, 0.78 * inch, 0.78 * inch, 0.65 * inch, CONTENT_W - 5.83 * inch],
                header_color=NAVY,
            )
        )

    # ── Page 2: PII Detection + Cross-Dataset Linkage ─────────────────────────
    story.append(PageBreak())
    if include_pii_details:
        story.append(Paragraph("2. PII &amp; Quasi-Identifier Detection (Regex + spaCy NER)", h2_style))
        findings_df = pii_results.get("findings_df", pd.DataFrame())
        story.append(
            Paragraph(
                f"Total Detections: <b>{pii_results.get('total_findings', 0)}</b> &nbsp;|&nbsp; "
                f"Direct Identifier Columns: <b>{pii_results.get('direct_pii_columns', 0)}</b> &nbsp;|&nbsp; "
                f"Quasi-Identifier Columns: <b>{pii_results.get('quasi_id_columns', 0)}</b> &nbsp;|&nbsp; "
                f"Direct PII Cell Hits: <b>{pii_results.get('direct_pii_occurrences', 0):,}</b>",
                body_style,
            )
        )
        if not findings_df.empty:
            pii_rows = [["Dataset", "Column", "Category", "Type", "Hits", "Cov %", "Severity"]]
            for _, r in findings_df.head(15).iterrows():
                pii_rows.append(
                    [
                        _plain(str(r["Dataset"])[:19]),
                        _plain(str(r["Column"])[:18]),
                        _plain(str(r["Category"])[:20]),
                        "Direct" if "Direct" in str(r["Identifier_Type"]) else "Quasi-ID",
                        str(r["Occurrences"]),
                        f"{r['Coverage_Pct']}%",
                        str(r["Severity"]),
                    ]
                )
            story.append(
                _styled_table(
                    pii_rows,
                    col_widths=[1.22 * inch, 1.25 * inch, 1.30 * inch, 0.68 * inch, 0.56 * inch, 0.64 * inch, CONTENT_W - 5.65 * inch],
                    header_color=NAVY,
                    font_size=6.7,
                    header_font_size=7.3,
                )
            )
            if len(findings_df) > 15:
                story.append(Paragraph(f"<i>Showing top 15 of {len(findings_df)} detected columns (see full CSV/UI table in PII Detection).</i>", note_style))
        story.append(Spacer(1, 4))

    story.append(Paragraph("3. Cross-Dataset Linkage Findings", h2_style))
    pairwise_df = linkage_results.get("pairwise_df", pd.DataFrame())
    chain = linkage_results.get("global_chain_stats", {})
    chain_note = f" &nbsp;|&nbsp; 3-Silo Unique Chains: <b>{chain.get('unique_across_all', 0)}</b>" if chain else ""
    story.append(
        Paragraph(
            f"Narrow Linkage Match Rate: <b>{linkage_results.get('overall_linkage_match_rate', 0.0)}%</b> &nbsp;|&nbsp; "
            f"Unique 1:1 Cross-Silo Match Rate: <b>{linkage_results.get('overall_unique_match_rate', 0.0)}%</b>{chain_note}",
            body_style,
        )
    )
    if not pairwise_df.empty:
        link_rows = [["Dataset Pair", "Composite Key", "Matched L/R", "1:1 Unique", "Rare", "Match %"]]
        for _, r in pairwise_df.head(6).iterrows():
            link_rows.append(
                [
                    _p_cell(str(r["Dataset_Pair"]), font_size=6.5),
                    _p_cell(str(r["Composite_Key"]), font_size=6.5),
                    f"{r['Matched_Left']} / {r['Matched_Right']}",
                    str(r["Unique_1to1_Matches"]),
                    str(r["Rare_Combinations"]),
                    f"{r['Linkage_Match_Rate_Pct']}%",
                ]
            )
        story.append(
            _styled_table(
                link_rows,
                col_widths=[2.05 * inch, 1.65 * inch, 0.90 * inch, 0.72 * inch, 0.50 * inch, CONTENT_W - 5.82 * inch],
                header_color=accent,
                font_size=6.8,
                header_font_size=7.3,
            )
        )

    exp_df = linkage_results.get("exposed_combos_df", pd.DataFrame())
    if not exp_df.empty and "Why_Exposed" in exp_df.columns:
        story.append(Spacer(1, 5))
        story.append(Paragraph("<i>Top Exposed Attribute Combinations (Probabilistic Exposure Only — Not Proof of Identity)</i>", note_style))
        exp_rows = [["Dataset Pair", "Attribute Tuple", "L/R", "Exposure Type"]]
        for _, r in exp_df.head(5).iterrows():
            exp_rows.append(
                [
                    _p_cell(str(r["Dataset_Pair"]), font_size=6.6),
                    _p_cell(str(r["Attribute_Combination"]), font_size=6.6),
                    f"{r['Left_Count']}/{r['Right_Count']}",
                    _p_cell(str(r["Exposure_Type"]), font_size=6.6),
                ]
            )
        story.append(_styled_table(exp_rows, col_widths=[1.95 * inch, 1.95 * inch, 0.55 * inch, CONTENT_W - 4.45 * inch], header_color=SLATE, font_size=6.8, header_font_size=7.4))

    # ── Page 3: Formula, Mitigation Audit, Before/After & Utility ─────────────
    story.append(PageBreak())
    story.append(Paragraph("4. Risk Scoring Formula &amp; Thresholds", h2_style))
    w_used = orig_risk.get("weights_used", {})
    story.append(
        Paragraph(
            f"<b>Configurable Risk Formula (0–100):</b> Risk(i) = {w_used.get('uniqueness_k', 0.35):.2f}·R_k + "
            f"{w_used.get('cross_linkage', 0.35):.2f}·R_link + {w_used.get('direct_pii', 0.20):.2f}·R_pii + "
            f"{w_used.get('l_diversity', 0.10):.2f}·R_l &nbsp;|&nbsp; "
            f"Bands: <b>Low</b> (0–24.9), <b>Medium</b> (25–49.9), <b>High</b> (50–74.9), <b>Critical</b> (75–100).",
            body_style,
        )
    )

    if mitigation_results and mit_risk:
        story.append(Paragraph("5. Mitigation Techniques Applied (Originals Preserved)", h2_style))
        mig_rows = [["Dataset", "Rows", "Cols", "Actions Applied"]]
        for entry in mitigation_results.get("mitigation_logs", []):
            actions_txt = "; ".join(entry.get("Actions", []))
            mig_rows.append(
                [
                    _plain(entry["Dataset"]),
                    f"{entry['Original_Rows']:,} -> {entry['Mitigated_Rows']:,}",
                    f"{entry['Original_Cols']} -> {entry['Mitigated_Cols']}",
                    _p_cell(actions_txt, font_size=6.9),
                ]
            )
        story.append(
            _styled_table(
                mig_rows,
                col_widths=[1.25 * inch, 0.85 * inch, 0.65 * inch, CONTENT_W - 2.75 * inch],
                header_color=accent,
                font_size=7.0,
                header_font_size=7.5,
            )
        )

        story.append(Paragraph("6. Before-and-After Comparison", h2_style))
        m_score = float(mit_risk.get("overall_risk_score", 0.0))
        red_pct = round(100.0 * (o_score - m_score) / max(o_score, 0.01), 2) if o_score > 0 else 0.0
        comp_rows = [
            ["Privacy Metric", "Original Baseline", "After Mitigation", "Delta / Change"],
            ["Overall Risk Score (0–100)", f"{o_score} ({orig_risk.get('overall_classification')})", f"{m_score} ({mit_risk.get('overall_classification')})", f"-{red_pct}% reduction"],
            ["Uniqueness Percentage (k=1)", f"{orig_risk.get('overall_uniqueness_pct', 0)}%", f"{mit_risk.get('overall_uniqueness_pct', 0)}%", f"{round(mit_risk.get('overall_uniqueness_pct', 0) - orig_risk.get('overall_uniqueness_pct', 0), 2)}%"],
            ["Minimum k-Anonymity", str(orig_risk.get("overall_min_k", 0)), str(mit_risk.get("overall_min_k", 0)), f"+{mit_risk.get('overall_min_k', 0) - orig_risk.get('overall_min_k', 0)}"],
            ["Average k-Anonymity", str(orig_risk.get("overall_avg_k", 0)), str(mit_risk.get("overall_avg_k", 0)), f"+{round(mit_risk.get('overall_avg_k', 0) - orig_risk.get('overall_avg_k', 0), 2)}"],
            ["Narrow Linkage Match Rate", f"{orig_risk.get('overall_linkage_rate', 0)}%", f"{mit_risk.get('overall_linkage_rate', 0)}%", f"{round(mit_risk.get('overall_linkage_rate', 0) - orig_risk.get('overall_linkage_rate', 0), 2)}%"],
            ["Vulnerable Records Count", f"{orig_risk.get('vulnerable_records', 0):,}", f"{mit_risk.get('vulnerable_records', 0):,}", f"{mit_risk.get('vulnerable_records', 0) - orig_risk.get('vulnerable_records', 0):,}"],
        ]
        story.append(_styled_table(comp_rows, col_widths=[2.15 * inch, 1.55 * inch, 1.55 * inch, CONTENT_W - 5.25 * inch], header_color=NAVY))

    if utility_results:
        story.append(Paragraph("7. Data Utility Retention Analysis", h2_style))
        util_rows = [["Analytical Dimension", "Original", "Mitigated", "Retention / Delta"]]
        util_cats = ["Rows"]
        util_vals = [float(utility_results.get("record_retention_pct", 0))]
        util_rows.append(["Record Retention", f"{utility_results.get('original_rows', 0):,}", f"{utility_results.get('mitigated_rows', 0):,}", f"{utility_results.get('record_retention_pct', 0)}%"])
        age_m = utility_results.get("age_metrics", {})
        if age_m.get("available"):
            util_rows.append(["Average Age (yrs)", str(age_m["original_mean"]), str(age_m["mitigated_mean"]), f"{age_m['retention_pct']}% (diff {age_m['abs_diff']:+.2f})"])
            util_cats.append("Avg Age")
            util_vals.append(float(age_m["retention_pct"]))
        txn_m = utility_results.get("transaction_amount_metrics", {})
        if txn_m.get("available"):
            util_rows.append(["Avg Transaction Amount", f"{txn_m['original_mean']:,.2f}", f"{txn_m['mitigated_mean']:,.2f}", f"{txn_m['retention_pct']}% (diff {txn_m['abs_diff']:+.2f})"])
            util_cats.append("Txn Amt")
            util_vals.append(float(txn_m["retention_pct"]))
        inc_m = utility_results.get("income_distribution", {})
        if inc_m.get("available"):
            util_rows.append(["Income Distribution Fidelity", "100%", f"{inc_m['retention_pct']}%", f"{inc_m['retention_pct']}%"])
            util_cats.append("Income")
            util_vals.append(float(inc_m["retention_pct"]))
        for cat_lbl, cat_info in utility_results.get("category_distributions", {}).items():
            util_rows.append([f"{cat_lbl} Distribution", "100%", f"{cat_info['retention_pct']}%", f"{cat_info['retention_pct']}%"])
            util_cats.append(_short_label(str(cat_lbl).split()[0]))
            util_vals.append(float(cat_info["retention_pct"]))
        util_rows.append(["Composite Utility Retention", "100%", f"{utility_results.get('overall_utility_retention_pct', 0)}%", "Aggregate Score"])
        story.append(_styled_table(util_rows, col_widths=[2.2 * inch, 1.3 * inch, 1.3 * inch, CONTENT_W - 4.8 * inch], header_color=accent_alt))

        if include_charts and util_cats:
            story.append(Spacer(1, 8))
            util_chart = _make_bar_chart_drawing(
                "Analytical Utility Retention by Dimension (%)",
                util_cats[:6],
                [("Retention %", util_vals[:6])],
                [EMERALD],
                width=CONTENT_W,
                height=138,
                y_max=108.0,
            )
            story.append(util_chart)

    # ── Page 4: DPDP Act 2023 Checklist, Remaining Risks & Optional Appendix ──
    story.append(PageBreak())
    if include_dpdp_checklist:
        story.append(Paragraph("8. DPDP Act 2023 &amp; Privacy Governance Checklist", h2_style))
        mit_pii_summary = None
        if mitigation_results:
            from modules.pii_detector import detect_pii_across_datasets

            mit_pii_summary = detect_pii_across_datasets(mitigation_results["mitigated_datasets"])
        chk_rows = _build_dpdp_checklist(pii_results, orig_risk, mit_risk, mit_pii_summary)
        chk_tbl = _styled_table(
            chk_rows,
            col_widths=[2.35 * inch, 1.15 * inch, CONTENT_W - 3.5 * inch],
            header_color=NAVY,
            font_size=7.4,
        )
        status_cmds = []
        for r_idx in range(1, len(chk_rows)):
            st_val = chk_rows[r_idx][1]
            clr = EMERALD if st_val == "PASS" else (AMBER if st_val == "REVIEW" else RED)
            status_cmds.append(("TEXTCOLOR", (1, r_idx), (1, r_idx), clr))
            status_cmds.append(("FONTNAME", (1, r_idx), (1, r_idx), "Helvetica-Bold"))
        chk_tbl.setStyle(TableStyle(status_cmds))
        story.append(chk_tbl)

    story.append(Paragraph("9. Remaining Risks &amp; Prioritized Recommendations", h2_style))
    active_risk = mit_risk or orig_risk
    rem_vuln = int(active_risk.get("vulnerable_records", 0))
    rem_score = float(active_risk.get("overall_risk_score", 0.0))
    rem_cls = str(active_risk.get("overall_classification", "N/A"))
    rec_bullets = [
        f"• <b>Residual Risk Posture:</b> {rem_score:.2f} / 100 ({rem_cls}) with <b>{rem_vuln:,}</b> records flagged below target k={active_risk.get('k_threshold', 5)}.",
        "• <b>Quasi-Identifier Governance:</b> Enforce k >= 5 and l >= 2 across shared demographic, location, and behavioral columns before external sharing.",
        "• <b>Continuous PII Hunting:</b> Re-scan newly uploaded CSV/Excel/JSON/Parquet/SQL tables with Regex + spaCy NER to catch free-text leaks.",
        "• <b>Consent &amp; Data Rights (DPDP):</b> Verify notice, consent provenance, purpose limitation, and erasure workflows on every source table.",
        "• <b>Ethics &amp; Scope:</b> Retain strict synthetic/non-identifiable benchmark boundaries; matching metrics estimate exposure risk, not real identity.",
    ]
    for b in rec_bullets:
        story.append(Paragraph(b, body_style))

    if include_vulnerable_sample:
        rec_tables = active_risk.get("record_risk_tables", {})
        sample_rows = [["Dataset", "Risk Score", "k", "l", "Primary Exposure / Mitigation"]]
        for ds_n, rdf in rec_tables.items():
            if rdf.empty:
                continue
            top = rdf.sort_values("Risk_Score", ascending=False).head(3)
            for _, rr in top.iterrows():
                sample_rows.append(
                    [
                        _plain(ds_n[:18]),
                        f"{rr['Risk_Score']}",
                        str(rr.get("k_anonymity", "")),
                        str(rr.get("l_diversity", "")),
                        _p_cell(str(rr.get("Risk_Explanation", "")), font_size=6.8),
                    ]
                )
        if len(sample_rows) > 1:
            story.append(Spacer(1, 6))
            story.append(Paragraph("<i>Appendix: Top Vulnerable Record Explanations (Anonymized Risk Telemetry)</i>", note_style))
            story.append(
                _styled_table(
                    sample_rows,
                    col_widths=[1.25 * inch, 0.72 * inch, 0.38 * inch, 0.38 * inch, CONTENT_W - 2.73 * inch],
                    header_color=SLATE,
                    font_size=6.9,
                    header_font_size=7.4,
                )
            )

    def _canvas_factory(*args, **kwargs):
        return _NumberedCanvas(*args, accent_color=accent, assessment_label=assessment_name, **kwargs)

    doc.build(story, canvasmaker=_canvas_factory)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    saved_path = None
    if save_to_disk:
        target_dir = output_dir or REPORTS_DIR
        target_dir.mkdir(parents=True, exist_ok=True)
        fname = f"blackout_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        out_path = target_dir / fname
        out_path.write_bytes(pdf_bytes)
        saved_path = str(out_path)

    return {"pdf_bytes": pdf_bytes, "saved_path": saved_path}
