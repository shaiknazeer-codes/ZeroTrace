"""Local text-only PDF rendering. No HTML, external assets or active links."""
from io import BytesIO
from time import monotonic

from fastapi import HTTPException
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas

from app.report_data import SEVERITIES

INK = "#13293C"
MUTED = "#465F71"
TEAL = "#006B63"
WIDTH, HEIGHT = A4


class PDF:
    def __init__(self, doc):
        self.buffer = BytesIO()
        self.canvas = Canvas(self.buffer, pagesize=A4, pageCompression=1)
        self.canvas.setTitle("ZeroTrace security assessment")
        self.canvas.setAuthor("ZeroTrace")
        self.doc = doc
        self.deadline = monotonic()+5
        self.page()

    def page(self):
        c = self.canvas
        if c.getPageNumber() > 120 or monotonic() > self.deadline:
            raise HTTPException(413, "Report rendering budget exceeded")
        c.setFillColor(HexColor(INK))
        c.rect(0, HEIGHT-58, WIDTH, 58, fill=1, stroke=0)
        c.setFillColorRGB(1,1,1)
        c.setFont("Helvetica-Bold",15)
        c.drawString(40,HEIGHT-36,"ZeroTrace")
        c.setFont("Helvetica",9)
        c.drawRightString(WIDTH-40,HEIGHT-35,"PRIVATE    /    "+self.doc["source"].upper())
        c.setFillColor(HexColor(MUTED))
        c.setFont("Helvetica",8)
        c.drawString(40,28,"Live automated scanning is not implemented.    /    "+self.doc["report_id"][:12])
        c.drawRightString(WIDTH-40,28,f"Page {c.getPageNumber()}")
        self.y = HEIGHT-89

    def room(self, height):
        if self.y-height < 42:
            self.canvas.showPage()
            self.page()

    def line(self, value, size=10, color=INK, bold=False):
        font = "Helvetica-Bold" if bold else "Helvetica"
        c = self.canvas
        rest = str(value).encode("cp1252","backslashreplace").decode("cp1252")
        while rest:
            self.room(size+5)
            n = min(len(rest),140)
            while c.stringWidth(rest[:n],font,size) > WIDTH-80:
                n -= 1
            if n<len(rest):
                n = rest.rfind(" ",0,n+1) if rest.rfind(" ",0,n+1)>n//2 else n
            c.setFillColor(HexColor(color))
            c.setFont(font,size)
            c.drawString(40,self.y,rest[:n])
            self.y -= size+5
            rest = rest[n:].lstrip()

    def section(self, label):
        self.room(78)
        self.y -= 12
        self.line(label,14,TEAL,True)
        self.y -= 4

    def finish(self):
        self.canvas.save()
        if self.buffer.tell() > 3145728 or monotonic()>self.deadline:
            raise HTTPException(413,"Report rendering budget exceeded")
        return self.buffer.getvalue()


def render(doc):
    pdf = PDF(doc)
    pdf.line("Security assessment",23,INK,True)
    pdf.line(doc["target"],15,TEAL,True)
    pdf.line(doc["provenance"],11,INK,True)
    pdf.line(doc["notice"],10,MUTED)
    pdf.section("Executive summary")
    pdf.line(doc["executive_summary"],11)
    pdf.section("Assessment record")
    pdf.line(f"Recorded  {doc['assessment_date']}    /    Generated  {doc['generated_at']}")
    pdf.line("Assessment ID  "+doc["assessment_id"],9,MUTED)
    pdf.line("Report ID  "+doc["report_id"],9,MUTED)
    if doc["file_sha256"]:
        pdf.line("File SHA-256  "+doc["file_sha256"],9,MUTED)
    coverage = doc["coverage_percent"]
    coverage_text = "Not assessed" if coverage is None else f"{coverage}%"
    pdf.line(f"{doc['ruleset']}    /    {doc['status']}    /    Coverage  {coverage_text}    /    {doc['total_entries']} entries")
    pdf.section("Findings by severity")
    pdf.line("     ".join(f"{s.title()}  {doc['severity_counts'][s]}" for s in SEVERITIES),11,INK,True)
    for severity in SEVERITIES:
        for item in doc["findings"][severity]:
            pdf.room(302)
            pdf.y -= 12
            pdf.line(f"{severity.upper()}    /    {item['ref']}    /    "+item["remediation_status"].replace("_"," "),9,TEAL,True)
            pdf.line(item["title"],13,INK,True)
            if doc["source"] == "import" and item["label"] != item["title"]:
                pdf.line("Imported title: "+item["label"],9,MUTED)
            pdf.line("Evidence   "+item["rule"]+"   /   "+item["evidence"],9,MUTED)
            pdf.y -= 3
            for heading, body in (("What this means",item["issue"]),("Why it matters",item["impact"])):
                pdf.line(heading,10,TEAL,True)
                pdf.line(body)
            pdf.line("How to fix it",10,TEAL,True)
            for number, step in enumerate(item["fix_steps"],1):
                pdf.line(f"{number}.  {step}")
            pdf.line("How to verify the fix",10,TEAL,True)
            pdf.line(item["verification"])
    if doc["other_evidence"]:
        pdf.section("Other evidence")
        for item in doc["other_evidence"]:
            pdf.room(42)
            pdf.line(f"{item['ref']}   {item['label']}   /   {item['outcome']}",10,INK,True)
            pdf.line(item["evidence"],9,MUTED)
    pdf.section("Dependency advisories")
    if not doc["advisories"]:
        pdf.line("No saved advisory review.")
    else:
        pdf.line("OSV   /   "+doc["osv_checked_at"])
        pdf.line(doc["advisory_guidance"])
        for package in doc["advisories"]:
            pdf.room(78)
            pdf.line(f"{package['ref']}    {package['status']}    {package['reason']}",10,INK,True)
            pdf.line(package["next_step"],9)
            for link in package["references"]:
                pdf.line(link["status"]+"   "+link["reference"]+"   "+", ".join(link["aliases"]),9,MUTED)
    pdf.section("AI insights - unverified")
    if not doc["ai_insights"]:
        pdf.line("No saved AI insights.")
    if doc["ai_limited"]:
        pdf.line("Showing 20 saved insights. Additional entries omitted.")
    for entry in doc["ai_insights"]:
        pdf.room(60)
        pdf.line(f"{entry['kind'].title()}    /    {entry['date']}    /    {entry['revision']}",10,TEAL,True)
        for label, notes in [("AI explanation",[entry["explanation"]]),
                             ("AI suggestion",entry["recommendations"]),
                             ("Unverified AI hypothesis",entry["unverified_hypotheses"])]:
            for note in notes:
                pdf.line(label+" ["+", ".join(note["refs"])+"]  "+note["text"])
        pdf.y -= 8
    return pdf.finish()
