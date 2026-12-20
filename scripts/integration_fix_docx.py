"""Generate docs/integration-fix.docx in the style of the other docs/*.docx:
    python scripts/integration_fix_docx.py docs/integration-fix.docx

US Letter, 1.25in side margins, Times New Roman 11pt, black only, Table Grid
tables, protocol listings as one-cell tables in Consolas 9.5pt."""
import re
import sys

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

OUT = sys.argv[1]
SERIF = "Times New Roman"
MONO = "Consolas"
BLACK = RGBColor(0, 0, 0)
TEXT_WIDTH = 6.0  # inches: 8.5 - 2 * 1.25

d = docx.Document()

# ---- page and styles ---------------------------------------------------------
for s in d.sections:
    s.page_width, s.page_height = Inches(8.5), Inches(11)
    s.left_margin = s.right_margin = Inches(1.25)
    s.top_margin = s.bottom_margin = Inches(1)


def strip_theme_fonts(el, face):
    for rf in el.iter(qn("w:rFonts")):
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            rf.attrib.pop(qn(a), None)
        for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rf.set(qn(a), face)
    for c in el.iter(qn("w:color")):
        for a in ("w:themeColor", "w:themeShade", "w:themeTint"):
            c.attrib.pop(qn(a), None)
        c.set(qn("w:val"), "000000")


strip_theme_fonts(d.styles.element, SERIF)

normal = d.styles["Normal"]
normal.font.name = SERIF
normal.font.size = Pt(11)
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.line_spacing = 1.08

for name, size in (("Heading 1", 14), ("Heading 2", 12)):
    st = d.styles[name]
    st.font.name = SERIF
    st.font.size = Pt(size)
    st.font.bold = True
    st.font.italic = False
    st.font.color.rgb = BLACK
    st.paragraph_format.space_before = Pt(14 if size == 14 else 10)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.keep_with_next = True

lb = d.styles["List Bullet"]
lb.font.name = SERIF
lb.font.size = Pt(11)
lb.paragraph_format.space_after = Pt(3)

# ---- inline markup: **bold**, //italic//, `code` ----------------------------------
TOKEN = re.compile(r"(`[^`]+`|\*\*.+?\*\*|//.+?//)")


def add_runs(p, text, size=None, italic=False, bold=False):
    for part in TOKEN.split(text):
        if not part:
            continue
        if part.startswith("`"):
            r = p.add_run(part[1:-1])
            r.font.name = MONO
            r.font.size = Pt((size or 11) - 1)
        elif part.startswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
            r.italic = italic
        elif part.startswith("//"):
            r = p.add_run(part[2:-2])
            r.italic = not italic
            r.bold = bold
        else:
            r = p.add_run(part)
            r.italic = italic
            r.bold = bold
        r.font.color.rgb = BLACK
        if size and not part.startswith("`"):
            r.font.size = Pt(size)
    return p


def para(text, italic=False, size=None, align=None, after=None):
    p = d.add_paragraph()
    add_runs(p, text, size=size, italic=italic)
    if align:
        p.alignment = align
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    return p


def h1(text):
    d.add_heading(text, level=1)


def h2(text):
    d.add_heading(text, level=2)


def bullet(text):
    p = d.add_paragraph(style="List Bullet")
    add_runs(p, text)
    return p


def set_cell_width(cell, inches):
    cell.width = Inches(inches)
    tcPr = cell._tc.get_or_add_tcPr()
    w = tcPr.find(qn("w:tcW"))
    if w is None:
        w = OxmlElement("w:tcW")
        tcPr.append(w)
    w.set(qn("w:w"), str(int(inches * 1440)))
    w.set(qn("w:type"), "dxa")


def cell_text(cell, text, bold=False, size=10):
    cell.paragraphs[0].text = ""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        add_runs(p, line, size=size, bold=bold)
        if bold:
            for r in p.runs:
                r.bold = True


def table(headers, rows, widths, size=10):
    assert abs(sum(widths) - TEXT_WIDTH) < 0.01, (headers, sum(widths))
    t = d.add_table(rows=1 + len(rows), cols=len(headers))
    t.style = d.styles["Table Grid"]
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for j, h in enumerate(headers):
        cell_text(t.rows[0].cells[j], h, bold=True, size=size)
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            cell_text(t.rows[i].cells[j], val, size=size)
    for row in t.rows:
        for j, wdt in enumerate(widths):
            set_cell_width(row.cells[j], wdt)
    # repeat header row on page breaks
    trPr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    th.set(qn("w:val"), "true")
    trPr.append(th)
    d.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def listing(text):
    t = d.add_table(rows=1, cols=1)
    t.style = d.styles["Table Grid"]
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = t.rows[0].cells[0]
    set_cell_width(cell, TEXT_WIDTH)
    trPr = t.rows[0]._tr.get_or_add_trPr()  # keep a listing on one page
    trPr.append(OxmlElement("w:cantSplit"))
    lines = text.strip("\n").split("\n")
    cell.paragraphs[0].text = ""
    for i, line in enumerate(lines):
        p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        r = p.add_run(line if line else " ")
        r.font.name = MONO
        r.font.size = Pt(9.5)
        r.font.color.rgb = BLACK
    d.add_paragraph().paragraph_format.space_after = Pt(2)


def quote(text, label=None):
    """Replacement text: indented, with a black rule on the left."""
    for k, chunk in enumerate(text.strip().split("\n\n")):
        p = d.add_paragraph()
        pf = p.paragraph_format
        pf.left_indent = Inches(0.3)
        pf.right_indent = Inches(0.15)
        pf.space_after = Pt(4)
        pPr = p._p.get_or_add_pPr()
        bdr = OxmlElement("w:pBdr")
        left = OxmlElement("w:left")
        for a, v in (("w:val", "single"), ("w:sz", "8"), ("w:space", "8"), ("w:color", "000000")):
            left.set(qn(a), v)
        bdr.append(left)
        # schema order: pBdr comes right after pStyle/keepNext/numPr, before spacing and ind
        anchor = pPr.find(qn("w:spacing"))
        if anchor is None:
            anchor = pPr.find(qn("w:ind"))
        if anchor is not None:
            anchor.addprevious(bdr)
        else:
            pPr.append(bdr)
        if label and k == 0:
            r = p.add_run(label + "  ")
            r.bold = True
            r.font.color.rgb = BLACK
        add_runs(p, chunk.replace("\n", " "))


def page_number_footer():
    p = d.sections[0].footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Integration Fix  |  ")
    r.font.size = Pt(9)
    r.font.name = SERIF
    run = p.add_run()
    run.font.size = Pt(9)
    for kind, txt in (("begin", None), (None, "PAGE"), ("end", None)):
        if kind:
            fc = OxmlElement("w:fldChar")
            fc.set(qn("w:fldCharType"), kind)
            run._r.append(fc)
        else:
            it = OxmlElement("w:instrText")
            it.set(qn("xml:space"), "preserve")
            it.text = txt
            run._r.append(it)


page_number_footer()

# =============================================================================
# Title
# =============================================================================
t = d.add_paragraph()
r = t.add_run("Integration Fix")
r.bold = True
r.font.size = Pt(18)
r.font.color.rgb = BLACK
t.paragraph_format.space_after = Pt(2)
para("IBC as a component of the verifiable shuffle and sliding-window compliance protocol",
     italic=True, size=11.5, after=8)
para(
    "Review and correction of Integrasi_IBC_Shuffle_Azka_Kresna-2.pdf (draft 3 October 2026). "
    "This document changes neither the IBC commitment nor any IBC protocol: every result in the "
    "proposed-method files continues to hold. It corrects how the integration document uses them, "
    "specifies the small interface IBC provides to the shuffle work, and lists the edits for the "
    "next draft of the integration document. Draft 6 October 2026.",
    italic=True,
)

# =============================================================================
h1("1. Purpose and scope")
# =============================================================================
para(
    "The integration document plans how Azka's verifiable shuffle and sliding-window compliance "
    "protocol (Alur A+ and Alur B+) uses IBC as a library. Its core is sound. A review against the "
    "IBC specification and the IBC implementation found five design problems and several precision "
    "gaps. This document records them (Section 2), specifies what IBC provides to the shuffle work "
    "(Section 3), gives the corrected statements (Sections 4 to 6), lists the edits to the "
    "integration document (Section 7), and reports how each claim was checked (Section 8)."
)
para(
    "**Sources.** The IBC protocols are defined in proposed-method.docx, proposed-method-ideq.docx, "
    "proposed-method-vver.docx and proposed-method-advanced.docx (15 to 22 September 2026). "
    "Definition 4 and Lemmas 1 to 3 on re-randomization exist only in IBC_Basic_Advanced.docx §C "
    "(12 September 2026); that section is the only part of the earlier draft cited here, because "
    "the revised files contain no shuffle material."
)
para(
    "**Scope.** IBC gains an interface for the shuffle work: a named re-randomization, derived "
    "generators, and a fixed context format. It contains no shuffle code. The permutations, the "
    "shuffle argument, the expiry gates and the range proof remain part of Azka's work: "
    "verifiable shuffling and sliding-window compliance stay outside the scope of the IBC work, "
    "and IBC builds only its side of the integration."
)
para(
    "**Notation.** As in the integration document, the group is written multiplicatively. "
    "c~ (read c-tilde) is a two-basis copy of a commitment."
)

# =============================================================================
h1("2. Findings")
# =============================================================================
table(
    ["#", "Issue", "PDF", "Severity", "Owner", "Here"],
    [
        ["1", "IBC proofs are asked to take a shared Merlin transcript from the caller", "p. 4", "must fix", "Kresna (decline)", "3.3, 7"],
        ["2", "cδ = Com(id, −v_k; rδ) doubles the identity in the zeroed slot", "p. 7, 11", "must fix", "Azka", "4.3, 7"],
        ["3", "The prover chooses the transaction set and the ages; nothing checks completeness or pairing", "p. 10, 11", "must fix", "both (assumption)", "4.4, 7"],
        ["4", "Azka's Stage 2 arguments are marked unchanged but now receive three-basis input; πsw, πagesw, πage are never verified", "p. 7, 11", "must fix", "Azka", "5, 7"],
        ["5", "DLR covers only g_iden, g_val, g_ran, not the shuffle or range-proof generators", "p. 3, 5, 13", "must fix", "Kresna + Azka", "3.2, 7"],
        ["6", "Theorem 7 lacks \"with valid openings\"; Π.VEq does not force c~ to be two-basis", "p. 1, 13", "should fix", "both", "4.1, 4.5"],
        ["7", "Cites the 12 September draft (Π.MIDEq bound 2/p, \"Section B.3\")", "p. 1, 4, 13", "should fix", "both", "7"],
        ["8", "A \"negative\" amount p − x can lower the hidden sum", "p. 8", "should fix", "both (assumption)", "4.4"],
        ["9", "ctx: slot reused for the age vector, no byte widths, round_id freshness unstated", "p. 3, 6", "should fix", "Kresna", "3.3"],
        ["10", "Editorial: blank pages, a struck-out line in the clean version, index and byte-count slips", "various", "editorial", "editor", "7"],
    ],
    [0.3, 2.55, 0.7, 0.75, 1.05, 0.65],
    size=9.5,
)

h2("2.1 What stays as written")
bullet("The three design decisions of §0: one round per user, the total ST stays hidden, three separate privacy layers.")
bullet("Lemma 5 (homomorphic sum) and the hidden-sum construction of Stage 3, with witness (N·id, r_sum − r_s).")
bullet("Stage 0: one Π.MIDEq over (c_ref, c_1, …, c_N), with c_ref in position 1, per vector.")
bullet("Stage 2: Π.TxVer(c_ref, c_new, v' = 0) in place of revealing r_new.")
bullet("Re-randomization through ReRand (Definition 4), with the prover keeping r + ρ (Lemma 3).")
para("Each of these was checked against the IBC implementation (Section 8).")

# =============================================================================
h1("3. The IBC interface")
# =============================================================================
h2("3.1 Re-randomization")
para(
    "Definition 4 (IBC_Basic_Advanced.docx §C.1) becomes a named function of the IBC library. The "
    "mixer sees only c; the prover also updates the opening, because every later proof on a "
    "shuffle output needs r + ρ (Lemma 3)."
)
listing("""
ReRand(pp, c, rho)        = c · g_ran^rho        code: commitment::rerand
output's opening          = (id, v, r + rho)     Lemma 1; Opening::rerand
ReRand(ReRand(c, a), b)   = ReRand(c, a + b)     Alur B shuffles twice
""")
para(
    "Π.FullEq proves c' = ReRand(c, ρ) without revealing ρ (Mode B, §C.3). Every IBC proof "
    "(Π.IDEq, Π.VVer, Π.VEq, Π.FullEq, Π.TxVer, Π.MIDEq) accepts on a re-randomized commitment "
    "with the updated opening and rejects with the old one."
)

h2("3.2 Public parameters and derived generators (issue 5)")
para(
    "Every soundness argument in the specification ends in a non-trivial discrete-log relation "
    "among the generators in use, which DLR forbids. Theorem 7 combines the arguments of all "
    "components, so DLR must hold jointly over every generator in the round. The round uses more "
    "than IBC's three: a Bayer–Groth-style shuffle argument commits to the permutation "
    "(cA_rows, cB_rows) with a commitment key of several generators, and range proofs commonly "
    "use generator vectors. If those came from another source, nothing would rule out a party "
    "knowing a relation between them and g_iden. The integration document's claim that taking "
    "(g, h) from IBC.Setup makes DLR hold \"jointly over all three\" covers only IBC's part."
)
para("**Fix.** Derive every further generator with the same hash-to-group as Setup, one public label per generator:")
listing("""
Setup(1^λ)      unchanged: g_iden, g_val, g_ran, from the labels
                "IBC/v1/gen/iden", "IBC/v1/gen/val", "IBC/v1/gen/ran"
Aliases         g := g_val,   h := g_ran
Derived set S   G_S,i = HashToGroup(label_S,i),   i = 0, 1, ...
                label_S,i = "IBC/v1/gen/derived/" || S || "/" || u32_le(i)
Abort           if some G_S,i is the identity element or equals another
                generator (Setup step 3, extended; probability about n^2/p)
""")
para(
    "Two different pairs (S, i) never give the same label: labels of sets with equal length "
    "differ byte for byte, and labels of sets with different lengths differ in length. "
    "Generator i depends only on (S, i), so asking for more generators later extends a set "
    "without changing the generators already in use. No trusted setup is needed, for the same "
    "reason as [P3]."
)
para(
    "**pp.json.** A shared file, cited by both theses, lists each generator's label and 32-byte "
    "encoding. Any implementation reproduces a generator by hashing its label with SHA-512 and "
    "applying the ristretto255 one-way map to the 64 bytes (RFC 9496, element derivation; "
    "libsodium crypto_core_ristretto255_from_hash). The IBC library prints the file with "
    "`cargo run --example export_pp -- S=n`, one S=n per derived set."
)
table(
    ["Generator", "Label", "32-byte encoding (hex)"],
    [
        ["g_iden", "IBC/v1/gen/iden", "d47874bc8ca4f558116fa93fbb51474c\n6c39d165f423f7b54625e5b071321201"],
        ["g_val", "IBC/v1/gen/val", "daabecbf093fc1ec0e2b40f600b84736\ndf9519276cb431697652bc872c9e525f"],
        ["g_ran", "IBC/v1/gen/ran", "7a2cd623b6bdf05f52998960fe69d6d9\n4d860cdc519e9a857ed725fa49116a73"],
        ["G_ck,0 (example)", "IBC/v1/gen/derived/ck/ + u32_le(0)", "3ed6b53ea85ed966280b020a4a4742f8\ne71552a79f3107fc83daf44aea187d29"],
        ["G_ck,1 (example)", "IBC/v1/gen/derived/ck/ + u32_le(1)", "fc3c761f5333d5a3080503c124a4bee3\nba7568139e1e8618df057c38d2c1b46d"],
    ],
    [1.25, 2.2, 2.55],
    size=9.5,
)
para(
    "The set names (ck above is an example) and their sizes are Azka's to fix; pp.json is "
    "regenerated once they are known."
)

h2("3.3 The round context (issues 1 and 9)")
para(
    "The integration document asks every IBC proof to accept an existing Merlin transcript from "
    "the caller, Prove(pp, transcript, statement, witness). This is declined. The specification "
    "defines β = H(ds, pp, statement, ctx, t) as a pure function of those five inputs ([P2]). "
    "If a caller may pass in a transcript, a single statement left out of the hash brings back "
    "the weak Fiat-Shamir forgery of [P2]: the adversary fixes the proof first and then solves "
    "for a statement it fits. The shared transcript is also unnecessary:"
)
table(
    ["What the shared transcript was meant to prevent", "Already prevented by"],
    [
        ["A proof from one run of the round reused in another", "round_id in ctx"],
        ["A proof from one stage reused in another", "stage in ctx, and a distinct domain separator per protocol"],
        ["The prover changing c_ST between Stage 3 and Stage 4", "each proof hashes its own statement; c_ST is in the statement of Π.VEq (Stage 3) and must be in that of the range proof (Stage 4)"],
    ],
    [2.8, 3.2],
)
para(
    "The integration document's own ctx = (round_id, stage, slot) needs three repairs: Stage 0 "
    "separates the value proof from the age proof with slot = 1 although slot is defined as an "
    "output index; the byte widths are not given; and nothing says who chooses round_id. If the "
    "prover chooses it, the whole proof bundle of an old round can be replayed as a new one. The "
    "fixed layout below is passed as the ctx bytes of every IBC proof. No Prove or Verify changes, "
    "and Theorems 1 to 6 hold exactly as written."
)
table(
    ["Bytes", "Field", "Meaning"],
    [
        ["0..8", "tag", "\"IBCctx/1\", the format version"],
        ["8..40", "round_id", "issued by the verifier, fresh for every round, never accepted twice"],
        ["40", "stage", "the stage that consumes the proof: 0, 2 or 3"],
        ["41", "vector", "0 = value commitments, 1 = age commitments"],
        ["42..46", "slot", "u32 little-endian; 1-based output index, 0 when the proof covers a whole vector"],
        ["46..78", "prev", "optional: a hash of the round's earlier messages, or 32 zero bytes"],
    ],
    [0.8, 1.0, 4.2],
)
para("The IBC proofs of one round and their contexts (Alur A+ uses π0 and πsum only):")
table(
    ["Proof", "Protocol and statement", "stage", "vector", "slot"],
    [
        ["π0", "Π.MIDEq over (c_ref, c_1..N)", "0", "0", "0"],
        ["π0_age", "Π.MIDEq over (c_ref, c_age,1..N)", "0", "1", "0"],
        ["πbr", "Π.VEq bridge (c''_age,N, c~_age)", "2", "1", "N"],
        ["πtx", "Π.TxVer (c_ref, c_new, v' = 0)", "2", "0", "N"],
        ["πsum", "Π.VEq (c_sum, c_ST)", "3", "0", "0"],
    ],
    [0.8, 3.2, 0.65, 0.7, 0.65],
)
para("No two proofs share both domain separator and context.")

# =============================================================================
h1("4. Corrected statements")
# =============================================================================
h2("4.1 Lemma 4: the bridge (issue 6)")
para(
    "Azka's range proof and age gate work on two-basis commitments g^v · h^r. With "
    "(g, h) := (g_val, g_ran), such a commitment is an IBC commitment with id = 0, and Π.VEq "
    "connects it to an IBC commitment of the same value. Π.VEq proves only that c / c~ has no "
    "g_val part; it leaves the exponent of g_iden free, so on its own it does not show that c~ is "
    "two-basis. A c~ carrying a hidden g_iden term still passes. Soundness survives, because the "
    "two-basis argument run on c~ is itself a proof of knowledge of a two-basis opening, but the "
    "lemma must say that both proofs are needed."
)
quote(
    "**Lemma 4 (Bridge from three-basis to two-basis commitment).** Let pp be Kresna's public "
    "parameters and set Azka's (g, h) := (g_val, g_ran). For c = Com(id, v; r) and a two-basis "
    "commitment c~ = g_val^v · g_ran^r~ to the same value, c / c~ = g_iden^id · g_ran^(r − r~) "
    "lies in ⟨g_iden, g_ran⟩, so Π.VEq(c, c~) with witness (id, r − r~) is complete. Π.VEq alone "
    "does not show that c~ is two-basis, since it leaves the exponent of g_iden free. If, in "
    "addition, a knowledge-sound argument over (g, h) accepts on c~, then, given a valid opening "
    "(id, v, r) of c, the value in c~ equals v unless a non-trivial DLR relation among "
    "(g_iden, g_val, g_ran) is found. Hence a two-basis argument run on c~ establishes its claim "
    "for the value committed in c.\n\n"
    "//Proof sketch.// Completeness follows from the definition of Com. For soundness, the "
    "extractor of Theorem 4 gives (a, b) with c / c~ = g_iden^a · g_ran^b, and the extractor of "
    "the two-basis argument gives (v~, r^) with c~ = g_val^v~ · g_ran^r^. With the opening of c "
    "this yields g_iden^(id − a) · g_val^(v − v~) · g_ran^(r − b − r^) = 1, a non-trivial "
    "relation unless v~ = v.  ∎"
)

h2("4.2 Lemma 5 and the hidden sum")
para(
    "Lemma 5 stands as written: ∏ c_j = Com(N·id, ∑ v_j; ∑ r_j), and re-randomization changes "
    "only the blinding. In Stage 3 the prover sends c_ST = g_val^ST · g_ran^r_s and proves "
    "Π.VEq(c_sum, c_ST) with witness (N·id, r_sum − r_s); the term g_iden^(N·id), which a "
    "two-basis range proof cannot handle, is absorbed into the witness. The verifier computes "
    "c_sum from the public commitments; ST is never revealed. Lemma 4's remark applies: the "
    "range proof on c_ST supplies the two-basis form."
)

h2("4.3 The zeroed slot (issue 2)")
para(
    "In Alur B, after the second shuffle the expired transaction sits at the public slot N. "
    "c_new = Com(id, 0; r_new) replaces slot N in the Stage 3 sum, and Π.TxVer(c_ref, c_new, "
    "v' = 0) proves, in zero knowledge, that c_new belongs to the owner of c_ref and commits to "
    "0. This replacement for the old check c_new = h^r_new is correct. The value clause protects "
    "the sum (a c_new committing to a negative amount would lower ST); the identity clause binds "
    "c_new, which Stage 3 does not, since Π.VEq ignores g_iden."
)
para(
    "The integration document sets cδ = Com(id, −v_k; rδ). But cδ is a difference, combined "
    "with slot N to bring its value to zero, and combining commitments adds every exponent, "
    "the identity included:"
)
listing("""
with identity:     c''_N · cδ = Com(id, v_k; r) · Com(id, −v_k; rδ)
                              = Com(2·id, 0; r + rδ)
                   not the user's commitment: Π.TxVer(c_ref, ·, 0) rejects

without identity:  c''_N · cδ = Com(id, v_k; r) · Com(0, −v_k; rδ)
                              = Com(id, 0; r + rδ)
                   the user's commitment, value 0
""")
para(
    "**Fix:** cδ ← Com(0, −v_k; rδ); c_new ← Com(id, 0; r_new) unchanged. The stated reason for "
    "giving cδ an identity (keeping the form Com(N·id, ·; ·) of Lemma 5) does not apply, because "
    "cδ is not part of the Stage 3 sum. The integration document does not show the relation the "
    "ExpiryUpdateArgument checks between c''_N, cδ and c_new; Azka states it explicitly. Whatever "
    "it is, the identities must add up to id(c_new) = id."
)

h2("4.4 Assumptions outside the proofs (issues 3 and 8)")
para(
    "Π.MIDEq proves that each submitted commitment belongs to the owner of c_ref. It does not "
    "prove that the submitted set is complete, that a committed age is true, or that a "
    "committed amount is sensible. In both pseudocodes the prover creates the commitments and "
    "sends them (step 1), while the Input row states that the verifier holds them. Whoever "
    "chooses the inputs controls the result:"
)
table(
    ["Cheat", "Passes", "Closed by"],
    [
        ["Leave a large transaction out of the round", "Stage 0, Stage 3; the omitted amount never enters ST", "A1"],
        ["Commit the ages in swapped order, so a recent large payment carries an old payment's age and is expired in Stage 2", "Stage 0 for both vectors: they are bound to c_ref separately, never to each other", "A2"],
        ["Commit an amount p − 7 000 (behaves as −7 000) next to 5 000 and 3 000; the total 1 000 lies in [0, B]", "Stage 0, Stage 3 and the range proof, which checks only the total", "A3"],
    ],
    [2.6, 2.6, 0.8],
)
para(
    "Like the authentication of c_ref that the specification already requires "
    "(proposed-method-advanced.docx §4), these lie outside every Sigma protocol and are stated "
    "as assumptions:"
)
bullet("**A0.** c_ref is signed by the KYC issuer, and the verifier checks the signature before any proof.")
bullet("**A1.** The verifier takes c_1, …, c_N from an authenticated source, for example a ledger to which every payment commitment was posted with its Π.TxVer at payment time, and not from the prover.")
bullet("**A2.** Each pair (c_i, c_age,i) was issued and signed together at payment time, and the age derives from the signed timestamp.")
bullet("**A3.** Every amount was range-checked at issuance (for example 0 ≤ v < 2^64), so the sum of N amounts cannot wrap around p. The alternative, a range proof per transaction, is future work.")
para(
    "A3 is where the open range-proof decision of the IBC specification (proposed-method-advanced.docx "
    "§3, caveat) becomes concrete: Stage 3 is the first protocol in which IBC reasons about a hidden "
    "value. How the verifier locates a user's commitments on the ledger without making that link "
    "public is a system design question for both theses."
)

h2("4.5 Theorem 7")
quote(
    "**Theorem 7 (Soundness of Π.AlurA+ and Π.AlurB+).** In the ROM, under DLR over all "
    "generators of the round (g_iden, g_val, g_ran and every derived set, Section 3.2), and under "
    "assumptions A0 to A3, assume ShuffleArgument, ExpiryUpdateArgument, ValueSwitchGate, "
    "MultNnpGate and the Persephone range proof are knowledge-sound. Then no PPT adversary can "
    "output an accepted round (round_id, c_ref, c_1..N, and in B+ c_age,1..N) together with valid "
    "openings of its commitments such that one of the following fails, except with negligible "
    "probability: (a) every c_i (and in B+ every c_age,i) carries the identity of c_ref; (b) c' "
    "(and c'') is a permuted re-randomization of c; (c) in B+, the slot replaced by c_new had "
    "age ≥ T, and c_new commits to value 0 under the identity of c_ref; (d) c_ST commits to the "
    "sum of the values in the (post-expiry) shuffled commitments; (e) that sum lies in [0, B].\n\n"
    "//Proof sketch.// (a) Theorem 3 applied to each vector with c_ref in position 1, with error "
    "at most (Q+1)/p per vector. (b) Soundness of ShuffleArgument; by Lemma 1 the identities and "
    "values of (a) carry over to the outputs. (c) The second shuffle with the same π' and the "
    "ExpiryUpdateArgument place the target's age commitment at slot N; Lemma 4, with the "
    "extractor of MultNnpGate, forces c~_age to carry that age, and the soundness of MultNnpGate "
    "forces age ≥ T; Theorem 5 with v' = 0 gives the claim about c_new. (d) The verifier "
    "computes c_sum itself, so by Lemma 5 it commits to N·id and the true post-expiry sum; "
    "Theorem 4 with the extractor of the range proof (as in Lemma 4) forces c_ST to commit to "
    "the same value. (e) Soundness of the range proof on c_ST; by A3 the sum does not wrap "
    "around p, so the value in [0, B] is the true total. Every IBC proof is bound to its ctx "
    "(Theorems 1(v), 3 to 5) and round_id is fresh, so no proof is reused across rounds, stages, "
    "vectors or slots. The total soundness error is the sum of the component errors, each "
    "negligible.  ∎"
)
table(
    ["Change from the integration document", "Reason"],
    [
        ["\"together with valid openings\"", "The form of Theorems 1 to 5 ([P1]). Pedersen commitments are perfectly hiding, so \"c_i carries the identity of c_ref\" has meaning only relative to an opening the adversary knows."],
        ["DLR over all generators of the round", "Section 3.2"],
        ["Assumptions A0 to A3", "Section 4.4"],
        ["(Q+1)/p for Π.MIDEq", "Theorem 3 of the revised specification; the earlier 2/p ignores an adversary grinding on ctx"],
        ["Lemma 4 used with the gate's and the range proof's extractor", "Section 4.1"],
        ["ValueSwitchGate and MultNnpGate named", "Section 5"],
    ],
    [2.4, 3.6],
)

# =============================================================================
h1("5. Azka's Stage 2 arguments (issue 4)")
# =============================================================================
para(
    "The integration document bridges only the age gate (MultNnpGate) and marks ValueSwitchGate "
    "and ExpiryUpdateArgument as unchanged, although they now receive three-basis IBC commitments "
    "(c', c'', c_age). Its own §0.1(b) says the expiry gate works on two-basis commitments. For "
    "each of these arguments, the next draft states one of:"
)
bullet("(i) the argument works for any homomorphic commitment with blinding on g_ran and runs unchanged on IBC commitments, with the reason; or")
bullet("(ii) it requires two-basis input and runs on a bridged copy, with a Π.VEq bridge proof as in step 12a.")
para(
    "In addition, the proofs πsw, πagesw and πage are made in steps 15 and 16 of the clean B+ "
    "pseudocode but are neither sent nor verified. A proof that is never verified constrains "
    "nothing: without a verified πage, nothing shows that the zeroed slot was at least T months "
    "old. Either send them and add verifier lines:"
)
listing("""
19a: b_sw  ← ValueSwitchGate.Verify(πsw) ∧ ValueSwitchGate.Verify(πagesw)
19b: b_age ← MultNnpGate.Verify(πage, c~_age)
33:  return b0 ∧ b1 ∧ b3 ∧ b_sw ∧ b_age ∧ b_br ∧ b_tx ∧ b_sum ∧ b2
""")
para(
    "or state that they are sub-proofs of π2, list c~_age among the inputs of π2, and mark step "
    "17 as changed. This section is Azka's to complete; IBC cannot check it."
)

# =============================================================================
h1("6. Corrected pseudocode: the IBC calls")
# =============================================================================
para(
    "The IBC calls drop the transcript argument and take the five-field context of Section 3.3; "
    "each Verify line takes the same context as its Prove line. Step 1 follows A0 to A2."
)
listing("""
Step 1 (A+ and B+)
  Verifier: check the KYC signature on c_ref (A0); fetch c_1..N
            (B+: and c_age,1..N) for this round from the authenticated
            ledger (A1, A2).
  Prover:   holds the openings (id, v_i, r_i) (B+: and (age_i, ra_i)).

A+  2: π0     ← Π.MIDEq.Prove(pp, (c_ref, c_1..N), ctx(0, 0, 0))
A+ 14: πsum   ← Π.VEq.Prove(pp, (c_sum, c_ST), ctx(3, 0, 0);
                            witness (N·id, r_sum − r_s))

B+  2: π0     ← Π.MIDEq.Prove(pp, (c_ref, c_1..N), ctx(0, 0, 0))
B+  3: π0_age ← Π.MIDEq.Prove(pp, (c_ref, c_age,1..N), ctx(0, 1, 0))
B+ 12: cδ     ← Com(0, −v_k; rδ);   c_new ← Com(id, 0; r_new)
B+ 14: πbr    ← Π.VEq.Prove(pp, (c''_age,N, c~_age), ctx(2, 1, N);
                            witness (id, r''_age,N − r~))
B+ 18: πtx    ← Π.TxVer.Prove(pp, (c_ref, c_new, v' = 0), ctx(2, 0, N))
B+ 26: πsum   ← Π.VEq.Prove(pp, (c_sum, c_ST), ctx(3, 0, 0);
                            witness (N·id, r_sum − r_s))

where ctx(stage, vector, slot) = (round_id, stage, vector, slot, prev)

Shuffle  x, y, z ← H_shuffle(round_id, c, c', cA_rows, cB_rows)
         (Azka's Fiat-Shamir over the full statement);
         likewise x2, y2, z2 over the Stage 2 statement
""")

# =============================================================================
h1("7. Edits to the integration document")
# =============================================================================
para(
    "Language follows the integration document: table rows, lemmas, theorems and pseudocode in "
    "English; free-standing paragraphs (§0, section introductions, notes) in Indonesian."
)
table(
    ["Fix", "Location", "Change", "Text"],
    [
        ["F1", "§1, row \"Transcript composition\" (p. 4)", "Keep Prove/Verify; bind through ctx", "7.1"],
        ["F2", "§1, row \"Context field ctx\" (p. 3)", "78-byte layout, verifier-issued round_id; \"Π.VVer\" → \"Π.TxVer\" for the expiry slot", "3.3, 7.1"],
        ["F3", "§1 Setup row (p. 3); §2.1 Parameter row (p. 5)", "Derived generators, pp.json, DLR over all generators", "3.2, 7.1"],
        ["F4", "§2.3, §2.5, §3 (p. 6, 8, 10–12)", "Drop tr; five-field ctx; shuffle challenges", "6, 7.1"],
        ["F5", "§0.1, Lemma 4 (p. 1)", "Corrected lemma and sketch", "4.1"],
        ["F6", "§2.4 step 11, §1 Π.TxVer note, §3.2 step 12", "cδ ← Com(0, −v_k; rδ); reason for Π.TxVer", "4.3, 7.1"],
        ["F7", "§2.4 steps 13–17; §3.2 (p. 7, 11)", "Status of each Stage 2 argument; verify πsw, πagesw, πage", "5"],
        ["F8", "New §0.2; §2.1 Input row; step 1", "Assumptions A0–A3", "4.4, 6, 7.1"],
        ["F9", "§4, Theorem 7 (p. 13)", "Corrected theorem and sketch", "4.5"],
        ["F10", "Header, §1, §4", "Cite the revised specification", "7.2"],
        ["F11", "§2.7 (p. 8)", "Byte totals", "7.3"],
        ["F12", "various", "Editorial", "7.4"],
    ],
    [0.45, 2.0, 2.9, 0.65],
    size=9.5,
)

h2("7.1 Replacement text")
para("**F1**, middle column of the row \"Transcript composition\":")
quote(
    "Prove and Verify keep their interface. Every IBC proof derives β = H(ds, pp, statement, ctx, t) "
    "inside Prove and Verify, as in [P2]. A proof is bound to the round through ctx (row \"Context "
    "field ctx\"): round_id, stage, vector and slot, and optionally prev, a hash of the round's "
    "earlier messages."
)
para("**F1**, right-hand column of the same row:")
quote(
    "A shared transcript is not needed, and the IBC specification does not allow it. [P2] "
    "defines β as a pure function of (ds, pp, statement, ctx, t). If a caller may pass in its own "
    "transcript, a single statement left out of the hash brings back the weak Fiat-Shamir forgery "
    "described in [P2] (proposed-method.docx §5.2): the adversary fixes the proof first and then "
    "solves for a statement it fits. The "
    "goal of the old row is met without it: round_id in ctx stops a proof from moving to another "
    "run of the round, stage in ctx together with the per-protocol domain separator stops it from "
    "moving to another stage, and every proof hashes its own statement, so c_ST cannot change "
    "between Stage 3 and Stage 4. If binding to earlier messages is still wanted, a hash of them "
    "goes into the prev field of ctx. The closing sentence of this section (\"Theorem 1 sampai 6 "
    "… tetap berlaku tanpa modifikasi\") is then literally true."
)
para("**F2**, middle column of the row \"Context field ctx\", followed by the table of contexts in Section 3.3:")
quote(
    "Fix ctx = RoundCtx(round_id, stage, vector, slot, prev), always 78 bytes: \"IBCctx/1\" (8) ‖ "
    "round_id (32) ‖ stage (1) ‖ vector (1) ‖ slot (4, little-endian) ‖ prev (32). stage ∈ {0, 2, 3}; "
    "vector = 0 for value commitments, 1 for age commitments; slot = 1-based output index, 0 when "
    "the proof covers a whole vector; prev = a hash of the round's earlier messages, or 32 zero "
    "bytes. round_id is issued by the verifier and never reused."
)
para("**F2**, right-hand column of the same row:")
quote(
    "Every field has a fixed width, so both implementations produce identical bytes and two "
    "different contexts never encode the same way. The vector field separates the two Stage 0 "
    "proofs (values and ages), which the previous draft told apart with slot = 1 although slot is "
    "defined as an output index. round_id must be issued by the verifier, or recorded so it is "
    "never accepted twice: if the prover chooses it, the whole proof bundle of an old round can be "
    "replayed as a new one. Without a fixed format, a Π.TxVer proof produced for the expiry slot in "
    "one round could be replayed in another round with the same commitments."
)
para("**F3**, middle column of the row \"Setup dan parameter\":")
quote(
    "Setup unchanged. Export the aliases g := g_val, h := g_ran for two-basis consumers. Every "
    "further generator a component of the round needs (the shuffle argument's commitment key, the "
    "range proof's generator vectors) is derived as HashToGroup(\"IBC/v1/gen/derived/\" ‖ set ‖ "
    "\"/\" ‖ u32_le(i)). A shared file pp.json lists the labels and 32-byte test vectors of g_iden, "
    "g_val, g_ran and of every derived set the round uses; both theses cite it."
)
para("**F3**, added to the right-hand column of the same row:")
quote(
    "Each component's security reduction ends in a non-trivial discrete-log relation among the "
    "generators that component uses. Theorem 7 combines all components, so DLR must hold jointly "
    "over every generator in the round, not only over IBC's three. A Bayer–Groth-style shuffle "
    "argument commits to the permutation with a commitment key of several generators, and range "
    "proofs commonly use generator vectors; if these came from elsewhere, nothing would rule out "
    "someone knowing a relation between them and g_iden. Deriving all of them with the same "
    "hash-to-group from public labels closes this without a trusted setup, for the same reason "
    "as [P3]."
)
para("**F3**, Parameter row of §2.1, replacing \"Taking them from IBC.Setup guarantees the DLR assumption holds jointly over all three\":")
quote(
    "Taking them, and every derived generator, from IBC's hash-to-group makes the DLR assumption "
    "hold jointly over all generators of the round."
)
para("**F4**, opening paragraph of §3, replacing the sentence that introduces tr:")
quote(
    "Bukti IBC tidak memakai transcript bersama. Setiap bukti IBC terikat ke ronde lewat "
    "ctx = (round_id, stage, vector, slot, prev) (Bagian 1). Argumen milik Azka (shuffle, expiry, "
    "gate, range proof) memakai challenge Fiat-Shamir masing-masing yang memuat seluruh "
    "statement-nya, termasuk round_id."
)
para("**F4**, §2.3 explanation, replacing \"Second, challenges come from the shared transcript …\":")
quote(
    "Second, the shuffle argument is made non-interactive with its own Fiat-Shamir challenge over "
    "its full statement and round_id; the later IBC proofs are bound to the round through ctx."
)
para("**F4**, §2.5 explanation, replacing \"The old cxt equality check is replaced by the shared transcript …\":")
quote(
    "The old cxt equality check is no longer needed: c_ST is part of the statement of Π.VEq in "
    "Stage 3 and of the range proof in Stage 4, so both challenges depend on it and the prover "
    "cannot change the sum between the stages."
)
para("**F6**, §2.4, replacing the first sentence of the explanation for steps 11 to 14:")
quote(
    "c_new must carry id: it replaces slot N in the Stage 3 sum and is bound to c_ref by Π.TxVer. "
    "cδ must carry identity 0: it is a difference, added to slot N to bring its value to zero, "
    "and adding commitments adds every exponent, the identity included. With cδ = Com(id, −v_k; rδ), "
    "c''_N · cδ = Com(2·id, 0; ·), which does not belong to the user, and Π.TxVer(c_ref, ·, 0) "
    "rejects the honest prover. cδ is not part of the Stage 3 sum, so it does not affect the form "
    "Com(N·id, ·; ·) of Lemma 5. The relation the ExpiryUpdateArgument checks between c''_N, cδ "
    "and c_new must be stated explicitly; in every case the identities must add up to "
    "id(c_new) = id."
)
para("**F6**, §1 Π.TxVer note and §2.4 step 18, added after \"… Π.MIDEq from Stage 0 would not catch it\":")
quote(
    "The value clause is what protects the sum: without it, a c_new committing to a negative "
    "amount would lower ST. Π.VVer(c_new, 0) would cover the value alone in 96 bytes; Π.TxVer is "
    "used because it also binds c_new to c_ref, so that every commitment in the round belongs to "
    "the registered user."
)
para("**F8**, new subsection after §0.1:")
quote(
    "**0.2 Asumsi di luar bukti.** Bukti IBC menyatakan bahwa setiap komitmen yang diserahkan "
    "milik pemilik c_ref. Bukti itu tidak menyatakan bahwa himpunan komitmen tersebut lengkap, "
    "bahwa usia yang dikomit benar, atau bahwa nilai yang dikomit masuk akal. Seperti autentikasi "
    "c_ref, ketiga hal ini berada di luar Sigma protocol dan dinyatakan sebagai asumsi.\n\n"
    "**A0.** c_ref ditandatangani oleh penerbit KYC, dan verifier memeriksa tanda tangan itu "
    "sebelum memeriksa bukti apa pun.\n\n"
    "**A1.** Verifier mengambil c_1..c_N dari sumber terautentikasi, misalnya ledger tempat setiap "
    "komitmen pembayaran diposting bersama Π.TxVer-nya pada saat pembayaran, bukan dari prover. "
    "Tanpa A1, prover dapat menghilangkan transaksi besar dari ronde dan tetap lolos.\n\n"
    "**A2.** Setiap pasangan (c_i, c_age,i) diterbitkan dan ditandatangani bersama pada saat "
    "pembayaran, dan usia diturunkan dari timestamp yang ditandatangani. Tanpa A2, prover dapat "
    "menukar usia antar transaksi, sehingga transaksi besar yang baru tampak kedaluwarsa, karena "
    "Stage 0 mengikat vektor nilai dan vektor usia ke c_ref secara terpisah.\n\n"
    "**A3.** Setiap nilai diperiksa rentangnya saat diterbitkan (misalnya 0 ≤ v < 2^64), sehingga "
    "jumlah N nilai tidak melampaui p. Tanpa A3, nilai p − x berperilaku seperti −x dan dapat "
    "menurunkan ST ke dalam [0, B], karena range proof di Stage 4 hanya memeriksa total. "
    "Alternatifnya adalah range proof per transaksi, yang dicatat sebagai future work.\n\n"
    "Bagaimana verifier menemukan komitmen milik seorang pengguna di ledger tanpa membuat "
    "keterkaitan itu publik adalah keputusan desain sistem gabungan dan perlu disepakati kedua "
    "penelitian."
)
para("**F8**, §2.1 Input row, appended to the new text:")
quote(
    "The verifier checks the KYC signature on c_ref (A0) and takes c_1..c_N, and in Alur B "
    "c_age,1..N, from the authenticated ledger (A1, A2), not from the prover."
)

h2("7.2 Citations (F10)")
table(
    ["Location", "Old", "New"],
    [
        ["Header, p. 1", "Mengacu pada: protocols.pdf (Kresna), IBC_Basic_Advanced.docx (revisi 12 September 2026), dan Pseudocode Alur A dan Alur B (Azka).",
         "Mengacu pada: proposed-method.docx, proposed-method-ideq.docx, proposed-method-vver.docx, dan proposed-method-advanced.docx (15–22 September 2026) untuk protokol IBC; IBC_Basic_Advanced.docx §C (12 September 2026) untuk Definition 4 dan Lemma 1–3; serta Pseudocode Alur A dan Alur B (Azka)."],
        ["§1, Π.VEq note, p. 4", "Add Lemma 4 and Lemma 5 to Section B.3",
         "Add Lemma 4 and Lemma 5 to the Π.VEq section of proposed-method-advanced.docx (§3) and to the thesis subsection \"Compatibility with verifiable shuffling\""],
        ["Lemma 5 sketch, p. 2", "(Lemma 1 of the IBC document)", "(Lemma 1, IBC_Basic_Advanced.docx §C.1)"],
        ["§4 Batasan, p. 13", "sesuai Bagian C.4 dokumen IBC", "sesuai Bagian C.4 IBC_Basic_Advanced.docx"],
        ["Theorem 7, p. 13", "Π.MIDEq error implied as 2/p", "(Q+1)/p, Theorem 3 of proposed-method-advanced.docx (Section 4.5)"],
    ],
    [1.2, 2.1, 2.7],
    size=9.5,
)

h2("7.3 Byte totals (F11)")
para(
    "Replace \"the IBC additions cost 96 bytes (Π.MIDEq) plus 96 bytes (Π.VEq) in Alur A+, and "
    "96 + 96 + 96 + 96 + 192 bytes in Alur B+\" with:"
)
quote(
    "the IBC additions cost 224 bytes in Alur A+ (π0, c_ST, πsum) and 640 bytes in Alur B+ "
    "(π0, π0_age, c~_age, πbr, πtx, c_ST, πsum), while ST and r_sum (64 bytes), and in Alur B+ "
    "also r_new (32 bytes), are no longer sent."
)
table(
    ["Item", "Alur A+ (bytes)", "Alur B+ (bytes)"],
    [
        ["π0 (Π.MIDEq, any n)", "96", "96"],
        ["π0_age (Π.MIDEq)", "—", "96"],
        ["c~_age (commitment)", "—", "32"],
        ["πbr (Π.VEq)", "—", "96"],
        ["πtx (Π.TxVer)", "—", "192"],
        ["c_ST (commitment)", "32", "32"],
        ["πsum (Π.VEq)", "96", "96"],
        ["**Added**", "**224**", "**640**"],
        ["No longer sent", "ST, r_sum: 64", "ST, r_sum, r_new: 96"],
    ],
    [2.6, 1.7, 1.7],
)
para("Proof sizes are the measured ones in results/ (tests/sizes.rs).")

h2("7.4 Editorial (F12)")
bullet("Pages 2 and 9 are almost empty: remove the page breaks after the sketch of Lemma 5 and after §2.7.")
bullet("§1 table header: \"LAMA (draf Azka saat ini)\" → \"LAMA (dokumen IBC saat ini)\"; the section's own introduction says the left column is the IBC document.")
bullet("§3.2, the clean version: delete the struck-out \"21: if c_new ≠ h^r_new return 0\" and renumber, since step 21 appears twice.")
bullet("§2.3: with c'_i = c_π(i) · g_ran^ρ_i the opening is r'_i = r_π(i) + ρ_i, not r_π^-1(i) + ρ_i. Use one convention throughout (IBC_Basic_Advanced.docx §C writes c'_π(i) = c_i · g_ran^ρ_i, the inverse one).")
bullet("§2.3: \"This is Mode B of the IBC document\" → \"Stage 0 follows Mode A (proofs on the inputs, before the shuffle); Stages 2 and 3 follow Mode B (proofs on the outputs, possible because the prover owns all commitments and keeps every ρ_i).\"")

# =============================================================================
h1("8. Verification")
# =============================================================================
para(
    "Every claim this document makes about IBC was run against the IBC implementation on "
    "6 October 2026. The interface of Section 3 is part of the crate (re-randomization in "
    "src/commitment.rs, derived generators in src/params.rs and examples/export_pp.rs, the round "
    "context in src/ctx.rs), and the contract tests are in tests/integration.rs: 104 unit tests "
    "and 19 contract tests pass, and cargo clippy reports nothing. Tests named limitation_ pass "
    "because the cheat goes through: each records a gap that an assumption closes."
)
table(
    ["Claim", "Test", "Result"],
    [
        ["Lemma 1: ReRand keeps (id, v); two ReRands are one", "rerand_keeps_identity_and_value, rerand_twice_is_rerand_once", "pass"],
        ["Lemma 3: every IBC proof works after ReRand, and needs r + ρ", "lemma3_every_proof_still_works_after_rerand, lemma3_needs_the_new_opening", "pass"],
        ["Generators match the published vectors; derived sets deterministic, distinct, extendable", "generators_match_published_test_vectors, derived_generators_* (3)", "pass"],
        ["ctx layout fixed; any changed field rejects the proof", "layout_is_fixed, every_field_changes_the_bytes, proof_does_not_move_between_rounds_stages_vectors_or_slots", "pass"],
        ["Lemma 4: bridge accepts equal values, rejects different ones", "lemma4_bridge_same_value_verifies, lemma4_bridge_wrong_value_fails", "pass"],
        ["Lemma 4 gap: Π.VEq accepts a c~ with a g_iden term", "lemma4_veq_alone_does_not_make_c_tilde_two_basis", "passes (records the gap)"],
        ["Lemma 5 and the hidden sum, witness (N·id, r_sum − r_s)", "lemma5_sum_commits_to_n_times_id, hidden_sum_verifies, hidden_sum_wrong_total_fails", "pass"],
        ["Π.TxVer(c_ref, c_new, 0) accepts a valid c_new, rejects a non-zero or foreign one", "txver_zero_binds_c_new, txver_zero_rejects_a_nonzero_c_new, txver_zero_rejects_a_foreign_c_new", "pass"],
        ["cδ with identity doubles it; cδ with identity 0 zeroes the slot", "delta_with_identity_doubles_it, delta_without_identity_zeroes_the_slot", "pass"],
        ["Stage 3 does not bind c_new's identity", "stage3_does_not_check_identity", "passes (records the gap)"],
        ["All IBC calls of one B+ round accept with the contexts of Section 3.3", "round_b_ibc_side_accepts", "pass"],
        ["A1, A2, A3 are needed", "limitation_an_omitted_transaction_goes_unnoticed, limitation_ages_can_be_paired_with_the_wrong_transaction, limitation_a_negative_value_lowers_the_hidden_sum", "pass (record the gaps)"],
    ],
    [2.05, 3.3, 0.65],
    size=8.5,
)

# =============================================================================
h1("9. Open items")
# =============================================================================
table(
    ["Item", "Owner"],
    [
        ["State the relation the ExpiryUpdateArgument checks between c''_N, cδ and c_new (Section 4.3)", "Azka"],
        ["State the status of ValueSwitchGate, MultNnpGate and ExpiryUpdateArgument on IBC commitments, and verify πsw, πagesw, πage (Section 5)", "Azka"],
        ["Name the derived generator sets and their sizes, so pp.json can be regenerated (Section 3.2)", "Azka, then Kresna"],
        ["How the verifier locates a user's commitments on the ledger without making the link public (A1)", "both"],
        ["Confirm the assumptions A0 to A3", "supervisor"],
        ["In Alur A+ the shuffle changes nothing the verifier checks: the sum over c' equals the sum over c up to blinding, so Stages 0, 3 and 4 could run on the inputs. State what Stage 1 adds in A+ (in B+ it hides k).", "Azka"],
    ],
    [5.0, 1.0],
)

zoom = d.settings.element.find(qn("w:zoom"))
if zoom is not None:
    zoom.set(qn("w:percent"), "100")

d.save(OUT)
print("saved", OUT)
