import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

TEMPLATE_PATH = r'C:/Users/SIVAGURU R.M/Downloads/SIH2026_Idea_Presentation_Template (1) (1).pptx'
OUTPUT_PATH = r'D:/sih/SIH2026_ConfigIQ_Winning_Finale_Presentation.pptx'
DOWNLOADS_OUTPUT = r'C:/Users/SIVAGURU R.M/Downloads/SIH2026_ConfigIQ_Winning_Finale_Presentation.pptx'

NAVY_PRIMARY = RGBColor(12, 28, 64)
HEADER_BG_1 = RGBColor(16, 37, 78)
HEADER_BG_2 = RGBColor(10, 102, 130)
HEADER_BG_3 = RGBColor(62, 38, 120)
HEADER_BG_4 = RGBColor(24, 94, 60)

CARD_BG = RGBColor(248, 250, 253)
CARD_BORDER = RGBColor(210, 222, 238)
CARD_BORDER_2 = RGBColor(180, 215, 225)
CARD_BORDER_3 = RGBColor(215, 200, 235)
CARD_BORDER_4 = RGBColor(195, 225, 205)

TEXT_DARK = RGBColor(18, 26, 43)
TEXT_MUTED = RGBColor(70, 85, 105)
TEXT_WHITE = RGBColor(255, 255, 255)
ACCENT_BLUE = RGBColor(26, 86, 219)

def update_team_ovals(prs, team_name='ConfigIQ'):
    for idx, slide in enumerate(prs.slides):
        for shape in slide.shapes:
            if 'oval' in shape.name.lower() and shape.has_text_frame:
                shape.text_frame.word_wrap = True
                p = shape.text_frame.paragraphs[0]
                p.text = team_name
                p.alignment = PP_ALIGN.CENTER
                for r in p.runs:
                    r.font.name = 'Arial'
                    r.font.size = Pt(13)
                    r.font.bold = True
                    r.font.color.rgb = NAVY_PRIMARY

def format_slide_1(slide):
    for shape in slide.shapes:
        if shape.name == 'Subtitle 3' and shape.has_text_frame:
            tf = shape.text_frame
            tf.word_wrap = True
            for p in tf.paragraphs:
                p.text = ''
            p0 = tf.paragraphs[0]
            p0.text = 'ConfigIQ: AI-Augmented Multi-Vendor Network Compliance and Security Auditor'
            p0.alignment = PP_ALIGN.LEFT
            p0.font.name = 'Georgia'
            p0.font.size = Pt(19)
            p0.font.bold = True
            p0.font.color.rgb = RGBColor(10, 80, 140)
            
            p1 = tf.add_paragraph()
            p1.text = 'Ternary Logic Engine  *  39+ Vendor Normalization  *  100% Air-Gapped Offline Operation'
            p1.font.name = 'Arial'
            p1.font.size = Pt(12)
            p1.font.color.rgb = RGBColor(80, 95, 120)

        elif shape.name == 'TextBox 9' and shape.has_text_frame:
            tf = shape.text_frame
            tf.word_wrap = True
            for p in tf.paragraphs:
                p.text = ''
            
            items = [
                ('Problem Statement ID : ', 'SIH26155'),
                ('Problem Statement Title : ', 'AI-Driven Network Configuration and Security Compliance Auditor'),
                ('Theme : ', 'Cyber Security / Smart Automation / Defense'),
                ('PS Category : ', 'Software'),
                ('Team ID : ', '18742'),
                ('Team Name : ', 'ConfigIQ'),
            ]
            
            for idx, (label, val) in enumerate(items):
                p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
                p.space_after = Pt(8)
                
                r_lbl = p.add_run()
                r_lbl.text = label
                r_lbl.font.name = 'Arial'
                r_lbl.font.size = Pt(13)
                r_lbl.font.bold = True
                r_lbl.font.color.rgb = NAVY_PRIMARY
                
                r_val = p.add_run()
                r_val.text = val
                r_val.font.name = 'Arial'
                r_val.font.size = Pt(13)
                r_val.font.bold = (label.startswith('Problem Statement ID') or label.startswith('Team Name'))
                r_val.font.color.rgb = ACCENT_BLUE if label.startswith('Team Name') else RGBColor(40, 50, 70)

def add_header_banner(slide, left, top, width, height, title, bg_color, icon_text=''):
    header_box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    header_box.fill.solid()
    header_box.fill.fore_color.rgb = bg_color
    header_box.line.color.rgb = bg_color
    
    tf = header_box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.text = (icon_text + '  ' + title) if icon_text else title
    p.alignment = PP_ALIGN.CENTER
    p.font.name = 'Arial'
    p.font.size = Pt(12)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    return header_box

def build_card(slide, left, top, width, height, header_title, header_bg, card_border, icon, items):
    header_h = Inches(0.46)
    
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    card.fill.solid()
    card.fill.fore_color.rgb = CARD_BG
    card.line.color.rgb = card_border
    card.line.width = Pt(1.5)
    
    add_header_banner(slide, left, top, width, header_h, header_title, header_bg, icon)
    
    tb = slide.shapes.add_textbox(left + Inches(0.16), top + header_h + Inches(0.08), width - Inches(0.32), height - header_h - Inches(0.16))
    tf = tb.text_frame
    tf.word_wrap = True
    
    for idx, (head, bullets) in enumerate(items):
        hp = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        hp.space_before = Pt(5) if idx > 0 else Pt(1)
        hp.space_after = Pt(2)
        
        hr = hp.add_run()
        hr.text = head
        hr.font.name = 'Arial'
        hr.font.size = Pt(10.5)
        hr.font.bold = True
        hr.font.color.rgb = header_bg
        
        for bullet in bullets:
            bp = tf.add_paragraph()
            bp.space_after = Pt(2.5)
            bp.level = 0
            
            br = bp.add_run()
            br.text = '* '
            br.font.name = 'Arial'
            br.font.size = Pt(9.5)
            br.font.bold = True
            br.font.color.rgb = header_bg
            
            if '::' in bullet:
                b_head, b_tail = bullet.split('::', 1)
                r_bhead = bp.add_run()
                r_bhead.text = b_head.strip() + ': '
                r_bhead.font.name = 'Arial'
                r_bhead.font.size = Pt(9)
                r_bhead.font.bold = True
                r_bhead.font.color.rgb = TEXT_DARK
                
                r_btail = bp.add_run()
                r_btail.text = b_tail.strip()
                r_btail.font.name = 'Arial'
                r_btail.font.size = Pt(9)
                r_btail.font.color.rgb = TEXT_MUTED
            else:
                r_b = bp.add_run()
                r_b.text = bullet.strip()
                r_b.font.name = 'Arial'
                r_b.font.size = Pt(9)
                r_b.font.color.rgb = TEXT_DARK

def format_slide_2(slide):
    for shape in slide.shapes:
        if shape.name == 'Title 1' and shape.has_text_frame:
            tf = shape.text_frame
            for p in tf.paragraphs:
                p.text = 'PROPOSED SOLUTION: ConfigIQ Network Compliance Platform'
                p.font.name = 'Times New Roman'
                p.font.size = Pt(24)
                p.font.bold = True
                p.font.color.rgb = NAVY_PRIMARY
        elif shape.name == 'TextBox 8':
            sp = shape._element
            sp.getparent().remove(sp)
    
    card_w = Inches(3.92)
    card_h = Inches(5.18)
    card_top = Inches(1.15)
    
    items_card1 = [
        ('Architecture and Scope', [
            'Vendor-Agnostic Engine:: Seamlessly parses and normalizes configurations across 39+ vendors (Cisco, Fortinet, Juniper, Arista, Palo Alto, SONiC).',
            'Unified Canonical Model:: Disparate syntaxes convert into a typed SecurityBaselineModel with line-exact evidence and SHA-256 integrity.',
            'Simultaneous Multi-Framework:: Single-pass cross-audit for CIS v8.0, NIST SP 800-53 Rev 5, DISA STIGs, and ISO/IEC 27001.',
        ]),
        ('Deployment and Operational Readiness', [
            '100% Air-Gapped / Zero Cloud:: Operates strictly offline with socket-guard isolation -- zero risk of classified network leaks.',
            'Multi-Modal Delivery:: Interactive Web Dashboard (FastAPI SPA), high-throughput CLI (1000+ files/min), and PDF/JSON reports.',
        ])
    ]
    
    items_card2 = [
        ('Eliminating Critical Industry Gaps', [
            'Manual Audit Bottlenecks:: Reduces 2-3 week manual configuration audits to sub-5 seconds per device across heterogeneous fleets.',
            'Vendor Blindspots Solved:: Decoupled AST seam architecture allows instant vendor support without modifying core engine.',
            'No Tool Sprawl:: Replaces fragmented vendor-specific tools with a single pane of glass for switches, routers, and firewalls.',
        ]),
        ('Actionable and Verified Remediation', [
            'Closed-Loop Fixes:: Generates ready-to-run vendor CLI remediation commands for every failed security control.',
            'Safety-First Execution:: SSH push module with dry-run verification, pre-change snapshot, and automated rollback.',
        ])
    ]
    
    items_card3 = [
        ('Breakthrough Technical Innovations', [
            '3-Valued Kleene Logic (K3):: Enforces PASS, FAIL, and NEEDS_REVIEW. Incomplete or ambiguous config is NEVER falsely rounded up to PASS.',
            'Grounded AI/NLP Adaptive Seam:: Offline ML (TF-IDF + SGD) and LLM fallback extracts candidate semantics; AI proposes, engine strictly verifies.',
            'Human-in-the-Loop Active Learning:: Discovered syntax is reviewed by admins and saved to persistent scoped storage without code changes.',
            'Zero False-Sense of Security:: Every verdict is bound to exact source line number, cryptographic hash, and origin tag.',
        ])
    ]
    
    build_card(slide, Inches(0.55), card_top, card_w, card_h, '1. PROPOSED SOLUTION & ARCHITECTURE', HEADER_BG_1, CARD_BORDER, '[+]', items_card1)
    build_card(slide, Inches(4.70), card_top, card_w, card_h, '2. HOW IT ADDRESSES THE PROBLEM', HEADER_BG_2, CARD_BORDER_2, '[*]', items_card2)
    build_card(slide, Inches(8.85), card_top, card_w, card_h, '3. INNOVATION & UNIQUENESS', HEADER_BG_3, CARD_BORDER_3, '[#]', items_card3)

def build_reference_card(slide, left, top, width, height, header_title, header_bg, card_border, icon, citations):
    header_h = Inches(0.38)
    
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    card.fill.solid()
    card.fill.fore_color.rgb = CARD_BG
    card.line.color.rgb = card_border
    card.line.width = Pt(1.5)
    
    add_header_banner(slide, left, top, width, header_h, header_title, header_bg, icon)
    
    tb = slide.shapes.add_textbox(left + Inches(0.15), top + header_h + Inches(0.05), width - Inches(0.30), height - header_h - Inches(0.10))
    tf = tb.text_frame
    tf.word_wrap = True
    
    for idx, (title, desc) in enumerate(citations):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_before = Pt(3.5) if idx > 0 else Pt(1)
        p.space_after = Pt(1.5)
        
        br = p.add_run()
        br.text = '> '
        br.font.name = 'Arial'
        br.font.size = Pt(9)
        br.font.bold = True
        br.font.color.rgb = header_bg
        
        tr = p.add_run()
        tr.text = title + ': '
        tr.font.name = 'Arial'
        tr.font.size = Pt(9)
        tr.font.bold = True
        tr.font.color.rgb = TEXT_DARK
        
        dr = p.add_run()
        dr.text = desc
        dr.font.name = 'Arial'
        dr.font.size = Pt(8.5)
        dr.font.color.rgb = TEXT_MUTED

def format_slide_6(slide):
    for shape in slide.shapes:
        if shape.name == 'Title 1' and shape.has_text_frame:
            tf = shape.text_frame
            for p in tf.paragraphs:
                p.text = 'RESEARCH, STANDARDS AND REFERENCES'
                p.font.name = 'Times New Roman'
                p.font.size = Pt(24)
                p.font.bold = True
                p.font.color.rgb = NAVY_PRIMARY
        elif shape.name == 'TextBox 8':
            sp = shape._element
            sp.getparent().remove(sp)
            
    col_w = Inches(6.00)
    row_h = Inches(2.50)
    top_r1 = Inches(1.18)
    top_r2 = Inches(3.82)
    left_c1 = Inches(0.55)
    left_c2 = Inches(6.78)
    
    q1 = [
        ('CIS Benchmarks v8.0', 'Center for Internet Security guidelines for Cisco IOS/XE, Fortinet FortiOS, Juniper Junos, and Arista EOS.'),
        ('NIST SP 800-53 Rev. 5', 'Security and Privacy Controls for Information Systems and Organizations (AC-2, AC-17, IA-5, SC-7, AU-2).'),
        ('DoD DISA STIGs', 'Defense Information Systems Agency Network Infrastructure and Perimeter Security Technical Implementation Guides.'),
        ('ISO/IEC 27001:2022', 'Annex A.8 Technological Controls for Information Security and Network Configuration Management.'),
    ]
    
    q2 = [
        ('Kleene 3-Valued Logic (K3)', 'Mathematical foundations for ternary truth semantics (PASS, FAIL, NEEDS_REVIEW) handling partial information.'),
        ('Deterministic AST and Grammar Parsing', 'Context-free grammar tokenization and AST generation for multi-vendor network configuration languages.'),
        ('Observation Provenance Model', 'Formal calculus binding security posture verdicts to exact line numbers and SHA-256 cryptographic hashes.'),
    ]
    
    q3 = [
        ('Scikit-Learn NLP Pipeline', 'Offline TF-IDF vectorization and Linear SGD classification for real-time syntactic feature extraction.'),
        ('Grounded Parameter Extraction', 'Hallucination-bounded LLM schema prompting with deterministic post-extraction grounding checks.'),
        ('Active Human-in-the-Loop Learning', 'Supervised review queue persisting newly learned syntax into scoped SQLite storage without redeployment.'),
    ]
    
    q4 = [
        ('CERT-In Cyber Directions (2022)', 'National Cyber Security Guidelines mandating continuous compliance for Critical Information Infrastructure.'),
        ('IETF RFC Standards', 'RFC 4253 (SSH Transport Layer), RFC 5424 (The Syslog Protocol), RFC 793 (Transmission Control Protocol).'),
        ('ReportLab and FastAPI Toolchain', 'Zero-egress, socket-guarded Python microservice architecture for local air-gapped deployment.'),
    ]
    
    build_reference_card(slide, left_c1, top_r1, col_w, row_h, '1. REGULATORY & COMPLIANCE BENCHMARKS', HEADER_BG_1, CARD_BORDER, '[1]', q1)
    build_reference_card(slide, left_c2, top_r1, col_w, row_h, '2. FORMAL METHODS & EVALUATION LOGIC', HEADER_BG_2, CARD_BORDER_2, '[2]', q2)
    build_reference_card(slide, left_c1, top_r2, col_w, row_h, '3. AI/NLP & ADAPTIVE LEARNING ARCHITECTURE', HEADER_BG_3, CARD_BORDER_3, '[3]', q3)
    build_reference_card(slide, left_c2, top_r2, col_w, row_h, '4. NATIONAL DEFENSE & TECHNICAL STANDARDS', HEADER_BG_4, CARD_BORDER_4, '[4]', q4)

def remove_slide_7(prs):
    if len(prs.slides) >= 7:
        from lxml import etree
        P_NS = 'http://schemas.openxmlformats.org/presentationml/2006/main'
        R_NS = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
        pres_part = prs.part
        pres_elem = pres_part._element
        rIdMap = {rel.target_partname: rId for rId, rel in pres_part.rels.items()}
        slide7 = prs.slides[6]
        slide7_rId = rIdMap.get(slide7.part.partname)
        sldIdLst = pres_elem.findall(f'{{{P_NS}}}sldIdLst/{{{P_NS}}}sldId')
        for sldId in sldIdLst:
            if sldId.get(f'{{{R_NS}}}id') == slide7_rId:
                sldId.getparent().remove(sldId)
                break

prs = Presentation(TEMPLATE_PATH)
format_slide_1(prs.slides[0])
format_slide_2(prs.slides[1])
format_slide_6(prs.slides[5])
update_team_ovals(prs, 'ConfigIQ')
remove_slide_7(prs)

prs.save(OUTPUT_PATH)
prs.save(DOWNLOADS_OUTPUT)
print('Generated successfully at: ' + OUTPUT_PATH)
print('Generated successfully at: ' + DOWNLOADS_OUTPUT)
