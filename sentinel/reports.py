import io
from datetime import datetime, time, timedelta
from typing import Literal
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select

from .auth import READ, audit
from .db import db_session, now
from .events import csv_download, iso, redact_text
from .models import (
    Alert,
    Audit,
    Event,
    Incident,
    IncidentAlert,
    Indicator,
    IndicatorMatch,
    Report,
    RuleMatch,
    Source,
)
from .operations import history

router = APIRouter(prefix="/api/reports", tags=["Reports"])
Kind = Literal["executive", "events", "detections", "incident", "authentication", "intelligence", "analyst"]
TITLES = {
    "executive": "SOC Executive Summary",
    "events": "Security Event Analysis",
    "detections": "Detection & Alert Summary",
    "incident": "Incident Investigation Report",
    "authentication": "Authentication Security Report",
    "intelligence": "Threat Intelligence Matches",
    "analyst": "Analyst Activity Report",
}
NAVY = colors.HexColor("#0B1324")
BLUE = colors.HexColor("#2563EB")
CYAN = colors.HexColor("#22D3EE")


class ReportInput(BaseModel):
    kind: Kind
    days: int = Field(7, ge=1, le=365)
    incident_id: int | None = Field(None, ge=1)


def scope(db, data):
    end = now()
    start = datetime.combine(end.date() - timedelta(days=data.days - 1), time.min)
    interval = f"{start:%d %b %Y} to {end:%d %b %Y} UTC"

    def window(column):
        return column.between(start, end)

    if data.kind in ("events", "authentication"):
        stmt = (
            select(Event.id, Event.timestamp, Source.name, Event.origin, Event.outcome, Event.message)
            .join(Source)
            .where(window(Event.timestamp))
        )
        if data.kind == "authentication":
            stmt = stmt.where(Event.category == "authentication")
        header = ("ID", "Time UTC", "Source", "Origin", "Outcome", "Message")
        advice = "Review event context and source coverage. Validate unusual patterns against change records."
        stmt = stmt.order_by(Event.timestamp.desc())
    elif data.kind == "detections":
        stmt = (
            select(Alert.id, Alert.created, Alert.title, Alert.severity, Alert.status)
            .where(window(Alert.created))
            .order_by(Alert.id.desc())
        )
        header = ("ID", "Time UTC", "Detection", "Severity", "Status")
        advice = "Review alert evidence and confirm whether observed indicators represent an incident."
    elif data.kind == "incident":
        stmt = select(Incident.id, Incident.title, Incident.status, Incident.severity, Incident.resolution)
        if data.incident_id:
            stmt = stmt.where(Incident.id == data.incident_id)
            interval = f"Incident #{data.incident_id} · as of {end:%d %b %Y} UTC"
        else:
            stmt = stmt.where(window(Incident.created))
        stmt = stmt.order_by(Incident.id.desc())
        header = ("ID", "Title", "Status", "Severity", "Resolution")
        advice = (
            "Verify containment actions independently and document follow-up work in the incident timeline."
        )
    elif data.kind == "intelligence":
        stmt = (
            select(
                IndicatorMatch.event_id,
                IndicatorMatch.created,
                Indicator.kind,
                Indicator.confidence,
                Indicator.value,
            )
            .join(Indicator)
            .where(window(IndicatorMatch.created))
            .order_by(IndicatorMatch.created.desc())
        )
        header = ("Event ID", "Time UTC", "Type", "Confidence", "Indicator")
        advice = "Validate the provenance and freshness of each matched indicator before escalation."
    elif data.kind == "analyst":
        stmt = (
            select(Audit.id, Audit.created, Audit.actor, Audit.action, Audit.detail)
            .where(window(Audit.created), Audit.action.startswith(("incident.")))
            .union_all(
                select(Audit.id, Audit.created, Audit.actor, Audit.action, Audit.detail).where(
                    window(Audit.created), Audit.action.startswith("alert.")
                )
            )
            .order_by(Audit.created.desc())
        )
        header = ("ID", "Time UTC", "Analyst", "Action", "Detail")
        advice = "Review ownership and follow-up actions for active investigations."
    else:
        rows = [
            (label, db.scalar(select(func.count()).select_from(model).where(window(column))))
            for label, model, column in (
                ("Normalized events", Event, Event.timestamp),
                ("Detection alerts", Alert, Alert.created),
                ("Incidents opened", Incident, Incident.created),
                ("Indicator matches", IndicatorMatch, IndicatorMatch.created),
            )
        ]
        return (
            interval,
            ("Metric", "Count"),
            rows,
            sum(value for _, value in rows),
            "Review high-severity indicators and investigate gaps in telemetry.",
        )
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    if data.kind == "incident" and data.incident_id and not total:
        raise HTTPException(404, "Incident not found")
    rows = [
        tuple(f"{value:%Y-%m-%d %H:%M}" if isinstance(value, datetime) else value for value in row)
        for row in db.execute(stmt.limit(100))
    ]
    if data.kind in ("events", "authentication"):
        rows = [(*row[:-1], redact_text(row[-1])) for row in rows]
    return interval, header, rows, total, advice


def incident_context(db, incident_id):
    alerts = db.execute(
        select(Alert.id, Alert.title, RuleMatch.evidence)
        .select_from(IncidentAlert)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .join(RuleMatch, RuleMatch.id == Alert.match_id)
        .where(IncidentAlert.incident_id == incident_id)
        .order_by(Alert.id)
        .limit(25)
    )
    evidence = [
        f"Alert #{alert_id} · {title} · events " + ", ".join(f"#{key}" for key in ids[:25])
        for alert_id, title, ids in alerts
    ]
    timeline = [
        f"{row['created']} · {row['actor']} · {row['text'][:350]}"
        for row in history(db, "incident", incident_id)[-25:]
    ]
    return {"Linked evidence": evidence, "Investigation timeline": timeline}


def metrics_chart(width, rows):
    chart = Drawing(width - 14, len(rows) * 22 + 8)
    maximum = max(1, *(value for _, value in rows))
    for index, (name, value) in enumerate(rows):
        y = (len(rows) - index - 1) * 22 + 8
        chart.add(String(0, y + 3, name, fontSize=8, fillColor=NAVY))
        chart.add(Rect(116, y, width - 192, 10, fillColor=colors.HexColor("#EDF3FB"), strokeColor=None))
        chart.add(Rect(116, y, (width - 192) * value / maximum, 10, fillColor=BLUE, strokeColor=None))
        chart.add(String(width - 24, y + 2, f"{value:,}", fontSize=8, textAnchor="end", fillColor=NAVY))
    return chart


def build_pdf(title, interval, header, rows, total, advice, sections=None):
    stream = io.BytesIO()
    doc = SimpleDocTemplate(
        stream,
        pagesize=A4,
        title=title,
        author="BakarCipher SentinelSIEM",
        leftMargin=46,
        rightMargin=46,
        topMargin=64,
        bottomMargin=54,
    )
    styles = getSampleStyleSheet()
    cover = ParagraphStyle("cover", fontName="Helvetica-Bold", fontSize=38, leading=43, textColor=NAVY)
    accent = ParagraphStyle("accent", fontName="Helvetica-Bold", fontSize=10, leading=16, textColor=BLUE)
    heading = ParagraphStyle(
        "heading", fontName="Helvetica-Bold", fontSize=15, leading=22, textColor=NAVY, spaceBefore=16
    )
    small = ParagraphStyle("small", fontSize=8, leading=11, alignment=TA_LEFT)
    intro = "This report summarizes stored SentinelSIEM activity for the selected scope."
    if len(header) > 2:
        intro += f" The query returned {total:,} records."
    body = [
        Spacer(1, 150),
        Paragraph("BAKARCIPHER / SENTINELSIEM", accent),
        Spacer(1, 18),
        Paragraph(escape(title), cover),
        Spacer(1, 24),
        Paragraph(escape(interval), styles["Heading2"]),
        Spacer(1, 8),
        Paragraph("Security Operations Intelligence · Internal Use", styles["Normal"]),
        PageBreak(),
        Paragraph("Executive summary", heading),
        Paragraph(intro, styles["BodyText"]),
        Paragraph("Scope", heading),
        Paragraph(escape(interval), styles["BodyText"]),
        Paragraph("Metrics &amp; evidence", heading),
    ]
    if rows:
        values = [list(header)] + [
            [Paragraph(escape(str(value if value is not None else "")[:420]), small) for value in row]
            for row in rows
        ]
        widths = [
            doc.width * fraction
            for fraction in ([0.65, 0.35] if len(header) == 2 else [0.08, 0.21, 0.19, 0.15, 0.37])
        ]
        table = Table(values, colWidths=widths, repeatRows=1, hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EDF3FB")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        body.append(table)
        if len(header) == 2:
            body.extend([Spacer(1, 14), metrics_chart(doc.width, rows)])
    else:
        body.append(Paragraph("No records are available for this scope.", styles["BodyText"]))
    for label, items in (sections or {}).items():
        body.append(Paragraph(label, heading))
        for item in items or ["No entries recorded."]:
            body.extend([Paragraph(escape(item), styles["BodyText"]), Spacer(1, 4)])
    body.extend(
        [
            Paragraph("Findings &amp; recommendations", heading),
            Paragraph(escape(advice), styles["BodyText"]),
            Paragraph("Limitations", heading),
            Paragraph(
                "Coverage depends on configured sources, event retention, and available evidence. Detail is limited to 100 records.",
                styles["BodyText"],
            ),
            Paragraph("Conclusion", heading),
            Paragraph("Record analyst conclusions in the investigation timeline.", styles["BodyText"]),
        ]
    )

    def page(canvas, document):
        width, height = A4
        canvas.setFillColor(NAVY)
        canvas.rect(0, height - 16, width, 16, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, height - 16, 115, 3, fill=1, stroke=0)
        canvas.setFillColor(NAVY)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(46, 30, "BAKARCIPHER   /   SECURITY OPERATIONS")
        canvas.drawRightString(width - 46, 30, f"{document.page:02}")

    doc.build(body, onFirstPage=page, onLaterPages=page)
    return stream.getvalue()


@router.get("")
def reports(user=READ, db=Depends(db_session)):
    return [
        {
            "id": row.id,
            "kind": row.kind,
            "title": TITLES[row.kind],
            "scope": row.scope,
            "created": iso(row.created),
        }
        for row in db.scalars(
            select(Report).where(Report.user_id == user.id).order_by(Report.id.desc()).limit(50)
        )
    ]


@router.post("/generate")
def generate(data: ReportInput, format: Literal["pdf", "csv"] = "pdf", user=READ, db=Depends(db_session)):
    if data.kind == "analyst" and user.role not in ("SOC_MANAGER", "SUPER_ADMIN"):
        raise HTTPException(403, "Analyst activity reports require manager access")
    if format == "csv" and user.role == "VIEWER":
        raise HTTPException(403, "CSV export requires analyst access")
    interval, header, rows, total, advice = scope(db, data)
    filename = f"sentinelsiem-{data.kind}"
    if format == "pdf":
        sections = (
            incident_context(db, data.incident_id) if data.kind == "incident" and data.incident_id else None
        )
        output = build_pdf(TITLES[data.kind], interval, header, rows, total, advice, sections)
        response = Response(
            output,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'},
        )
    else:
        response = csv_download(
            f"{filename}.csv", header, (dict(zip(header, row, strict=True)) for row in rows)
        )
    record = Report(
        user_id=user.id, kind=data.kind, scope={**data.model_dump(), "format": format, "range": interval}
    )
    db.add(record)
    audit(db, user.username, "report.generate", data.kind, interval)
    db.commit()
    return response
