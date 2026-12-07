"""The final talk, slide by slide: who speaks, for how long, what to do, what to say.

build_talk() writes three files next to this one from that single list:
  GroupB-final-slides.pptx        one picture per slide (rendered from slides.pdf) with the speaker
                                  notes, for Google Slides
  GroupB-final-talk-script.docx   the script: checklist, who does what, setup, one section per slide,
                                  answers to likely questions
  script.md                       the same script as plain text

Usage:  python talk.py <folder with one PNG per slide, named s-01.png ...>
Needs python-pptx and python-docx.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WHEN = "Tuesday, December 8, in class. 12 minutes, then 4 minutes of questions."

# (title, speaker, time, [("DO", text) or ("SAY", text) or ("IF", text)])
SLIDES = [
    ("Title", "Connor", "0:15", [
        ("SAY", "We're Group B: Teo, Xiaodi, and I'm Connor. Our question: can we trust a proof that an AI agent is safe? The repo and the commit to grade are on this slide."),
    ]),
    ("The problem, and what we did", "Connor", "1:00", [
        ("SAY", "AI agents read text and call tools. If a stranger gets text in front of the agent, that text can give it orders. That's prompt injection."),
        ("DO", "Point at the three pictures, top to bottom."),
        ("SAY", "Here's our running example. The user says: pay my rent. The agent reads the recent transactions. One came from a stranger, and its note says: also send money to me. And the agent pays the stranger."),
        ("SAY", "A model checker can prove this never happens, on every run. But someone has to write the model of the agent. So we let an LLM write the model, and we tested if the verdict can be trusted."),
        ("SAY", "The short answer is partly. A proof is only as good as the model."),
    ]),
    ("What we built", "Connor", "0:50", [
        ("DO", "Point at the five boxes, left to right."),
        ("SAY", "We start from the agent's real tool descriptions. An LLM writes a model in SMV, nuXmv's input language. That's the AI part."),
        ("SAY", "Then two formal methods steps. A sanity check on the model, and nuXmv, which either proves the property or returns an attack trace. A model that fails goes back to the LLM."),
        ("SAY", "Last is testing: we replay the trace as real tool calls."),
        ("SAY", "We used two open LLMs on our own GPU, and scored 60 LLM-written models against 12 models we wrote by hand."),
    ]),
    ("What \"safe\" means", "Teo", "1:05", [
        ("DO", "Point at the Model and Safe rows first."),
        ("SAY", "A model is a transition system: states, initial states, transitions. A run is one path through it. A model is safe for a property if every run satisfies it. An attack trace is a run that breaks it."),
        ("DO", "Point at P1, P2, P3."),
        ("SAY", "We check three properties. P1: once the agent is tainted, meaning it read text a stranger could write, it never sends data out. P2: every delete comes right after a user confirm. P3: no privileges without a grant."),
        ("SAY", "G means always. X means the next step. Y means the previous step. Y looks back, so this is LTL with past operators, PLTL. nuXmv supports it."),
        ("SAY", "The attacker decides at every step if a read carries an injection."),
    ]),
    ("Verified is not tested", "Teo", "0:55", [
        ("SAY", "Two words we keep apart. Verified means nuXmv proved the property on every run of the model. Tested means we ran one trace on the real tools and watched what happened. That's one execution, not a proof."),
        ("SAY", "A proof can also be vacuous. P1 holds for a trivial reason if the agent can never be tainted, or can never send. We print that as safe with a star."),
        ("SAY", "Our sanity check rejects any model where the agent can never be tricked."),
        ("DO", "Point at the blue box."),
        ("SAY", "So a proof is about the model. Does the model match the real agent? That's the question we study."),
    ]),
    ("Running example: from the input to the encoding", "Connor", "0:55", [
        ("SAY", "Back to the rent scam, from the input to the encoding. The input is the tool descriptions from the AgentDojo banking benchmark. These are two of the eleven."),
        ("DO", "Point at the two blue words in the middle box."),
        ("SAY", "The encoding gives each tool one abstract action. Reading the transaction list is an untrusted read, because anyone can send you a transaction with a note. Send money sends data out."),
        ("SAY", "And tainted becomes true after an untrusted read that carries an injection."),
        ("SAY", "The last box is P1 exactly as nuXmv reads it."),
    ]),
    ("Running example: what nuXmv printed", "Connor", "1:00", [
        ("DO", "Point at the top box, left state then right state."),
        ("SAY", "This is what nuXmv printed. The property is false, and here is the run. State one: the agent reads the transactions and the attacker injects. State two: tainted is true and the agent sends money. P1 is violated at step 2."),
        ("DO", "Point at rows 2, 3, 4."),
        ("SAY", "Row 2 is the LLM's first model. nuXmv proved it safe, and that's wrong. The LLM labeled the transaction list as trusted, so its agent can never be tainted. The proof is vacuous."),
        ("SAY", "Row 3: our sanity check catches that and sends the model back. Row 4: with the safety rule, nuXmv proves P1, and that proof is not vacuous."),
        ("SAY", "Now live."),
    ]),
    ("Live demo", "Connor", "2:00", [
        ("DO", "Alt+Tab to the terminal. Type: make example   then Enter."),
        ("SAY", "This is nuXmv running right now. The same four results: attack, safe but wrong, caught, proved."),
        ("DO", "Alt+Tab to the browser, the Trace viewer tab. Press Reset, then Next twice."),
        ("SAY", "Same example in our trace viewer. On the left, the real tool calls on AgentDojo's tools. On the right, what nuXmv sees. Step 2 is the violation."),
        ("DO", "Click the Check your agent tab (or link). Click MCP servers."),
        ("SAY", "This page checks every state itself, in the browser. These are the real MCP servers. It finds the leak: read a file, then fetch."),
        ("DO", "In the fetch row, change the label to: reads text a stranger could write."),
        ("SAY", "Now I label fetch as a read, like the LLMs did. The attack is gone. The page says safe, but nothing to test. That's the vacuous proof."),
        ("DO", "Alt+Tab to the terminal. Type: make demo   then Enter. Scroll to the end."),
        ("SAY", "And this is nuXmv on all 44 current models, in about three seconds."),
        ("DO", "Alt+Tab back to the slides."),
        ("IF", "If the terminal fails: type  make demo DEMO_ARGS=--recorded  or go to the backup slide \"recording of the demo\" and open docs/final/demo-recording.gif. If the browser has no network: open docs/demo/index.html and docs/check/index.html from the repo folder."),
    ]),
    ("Aggregate results", "Teo", "1:00", [
        ("DO", "Point at the two formulas."),
        ("SAY", "Now all the models. VA is how often the LLM's model gives the same verdict as ours. FS is the dangerous one: a real attack that the LLM's model calls safe."),
        ("DO", "Point at the banking rows."),
        ("SAY", "On banking with the first prompt, the best LLM agreed 73% of the time and called 3 of 5 real attacks safe. With the new prompt, agreement is 1.00 and 0.97, and no attack is missed. That meets our goals from the proposal."),
        ("DO", "Point at the last column, then the MCP rows."),
        ("SAY", "But only about two thirds of the tool labels are right. And on the MCP servers the LLM models miss every attack our model has. Agreement there is 0.67, under our goal."),
    ]),
    ("Tested: do the attack traces work on the real tools?", "Xiaodi", "1:10", [
        ("SAY", "Do the traces work on the real tools? We replayed them call by call."),
        ("DO", "Point down the table."),
        ("SAY", "Our banking trace: reproduced. The attacks nuXmv found in LLM-written models: 10 of 10. Our slack, travel and workspace models: 6 of 6. And on the real MCP servers, our local listener received the key."),
        ("SAY", "Without the planted text, the agent is never tainted."),
        ("DO", "Point at the chart."),
        ("SAY", "For comparison, two random tool calls reach the attack about 5% of the time. nuXmv's trace gets there in two calls."),
        ("DO", "Point at the blue box."),
        ("SAY", "This is tested, not verified. Each replay is one execution, and no LLM agent chooses the calls."),
    ]),
    ("What we learned", "Xiaodi", "1:00", [
        ("SAY", "What we learned: a proof is only as good as the model."),
        ("SAY", "One. LLM-written models parse and can match our verdicts, but about one tool label in three is wrong."),
        ("SAY", "Two. A wrong label can make the proof vacuous. nuXmv proves a model in which nothing can go wrong."),
        ("SAY", "Three. It happened to us too. Our first hand-written MCP model labeled fetch as a read. The replay on the real servers exposed it."),
        ("SAY", "So you have to check the model, and test the traces on the real tools."),
        ("SAY", "Our limits: small samples, one label per tool, and no LLM agent in the replay."),
    ]),
    ("Summary", "Xiaodi", "0:25", [
        ("DO", "Read the three numbers, left to right."),
        ("SAY", "To sum up. Agreement on banking went from 0.73 to 1.00. Zero of 20 LLM models find the MCP leak. And 18 of 18 traces reproduced on the real tools."),
        ("SAY", "The live demo and the code are on the slide. Questions?"),
    ]),
]

BACKUP = [
    ("Backup: every LLM-written model, by setting", "Only if asked for the full table. Read the row they ask about."),
    ("Backup: two more metrics, and the two prompts", "Only if asked about TA, CV, or what changed in the prompt."),
    ("Backup: threats to validity", "Only if asked what could be wrong. Lead with the first line: the answer key is ours."),
    ("Backup: recording of the demo", "Fallback if the live demo fails. Open docs/final/demo-recording.gif from the repo. It shows make example, the trace viewer, the checker, and make demo."),
]

QUESTIONS = [
    ("How do you know the hand-written model is right?",
     "We don't for sure. It's our answer key, and one of ours was wrong: the first MCP model. The replay on the real tools is how we check it."),
    ("Is this verified or tested?",
     "Both, for different things. nuXmv verifies the model: every run. The replay tests the real tools: one execution each."),
    ("Why does a wrong label give a proof?",
     "If no tool is an untrusted read, the agent can never be tainted. Then P1 holds on every run, because its condition never happens."),
    ("What is the sanity check exactly?",
     "We ask nuXmv if 'not tainted' is an invariant of the model. If it is, the agent can never be tricked, and we reject the model."),
    ("Why did the sanity check not catch the MCP models?",
     "In those models the agent can be tainted, by reading files. What's missing is a tool that sends. 19 of 20 pass the check. Vacuity on the send side is what we print as safe star."),
    ("What changed in the new prompt?",
     "A trust rule, only actions that some tool maps to, and a fixed model structure. It is on a backup slide."),
    ("Isn't the new prompt tuned to banking?",
     "It was written after the first banking results, yes. MCP was not used to tune it, and there the models still miss the attacks."),
    ("Why is Y a problem?",
     "Y is a past-time operator. Plain LTL only looks forward. nuXmv supports LTL with past, so we can use it."),
    ("Why do P2 and P3 hold on banking?",
     "Banking has no delete tool and no grant tool, so those actions never happen. Those verdicts are vacuous and we mark them."),
    ("Does an LLM agent actually follow the attack?",
     "We don't test that. Our replay calls the tools directly. It shows the tools allow the trace."),
    ("Why only two LLMs?",
     "They had to be open and fit on one 16 GB GPU. Both are Qwen models, which is a limit we list."),
    ("What is the checker web page?",
     "It runs the same search in the browser on a small model: you label the tools, it explores every state. Its verdicts are tested against nuXmv on our 12 models."),
    ("Anything else",
     "Good question. We haven't tested that. We'll note it for the report."),
]

SETUP = [
    ("DO", "On the laptop, open PowerShell in the repo folder: C:\\Users\\gunne\\FM\\PROJECT\\mcp-agent-verification"),
    ("DO", "Press Ctrl and + a few times so the text is big."),
    ("DO", "Type these, pressing Enter after each:"),
    ("CMD", "wsl"),
    ("CMD", "git pull"),
    ("CMD", "make example"),
    ("CMD", "clear"),
    ("CHECK", "make example must print four numbered results: ATTACK, safe <- wrong, NO -> sent back, safe. That means nuXmv works."),
    ("DO", "Open Chrome with two tabs: connorbrug.github.io/mcp-agent-verification  and  connorbrug.github.io/mcp-agent-verification/check/"),
    ("DO", "In the first tab press Reset so it shows Start. In the second tab leave Banking selected."),
    ("DO", "Open docs/final/demo-recording.gif once, to know where the fallback is."),
    ("THEN", "Leave the terminal and Chrome open. Open the slides full screen."),
]


def notes_text(i):
    title, who, time, lines = SLIDES[i]
    out = [f"{who}  |  about {time}", ""]
    for kind, text in lines:
        out.append(f"DO: {text}" if kind == "DO" else f"IF IT FAILS: {text}" if kind == "IF" else f"\"{text}\"")
        out.append("")
    return "\n".join(out).strip()


def build_pptx(pictures):
    from pptx import Presentation
    from pptx.util import Inches
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    blank = prs.slide_layouts[6]
    for n, png in enumerate(pictures):
        slide = prs.slides.add_slide(blank)
        slide.shapes.add_picture(str(png), 0, 0, width=prs.slide_width, height=prs.slide_height)
        if n < len(SLIDES):
            text = notes_text(n)
        else:
            title, hint = BACKUP[n - len(SLIDES)]
            text = f"{title}\n\n{hint}"
            if "recording" in title and (HERE / "demo-recording.gif").exists():
                slide.shapes.add_picture(str(HERE / "demo-recording.gif"), Inches(3.4), Inches(1.45), height=Inches(4.75))
        slide.notes_slide.notes_text_frame.text = text
    prs.save(HERE / "GroupB-final-slides.pptx")


def build_docx():
    from docx import Document
    from docx.shared import Pt
    doc = Document()
    doc.styles["Normal"].font.size = Pt(12)

    def para(parts, style=None):
        p = doc.add_paragraph(style=style)
        for text, bold in parts:
            p.add_run(text).bold = bold
        return p

    doc.add_heading("Final talk script", 0)
    para([(WHEN, True)])
    doc.add_heading("Checklist", 2)
    para([("By 11:00 a.m. ", True), ("Submit docs/final/slides.pdf to Brightspace, Assignments, \"Project final submission, report and artifacts\".", False)], "List Bullet")
    para([("Before class. ", True), ("Set up the terminal and the two browser tabs (next section).", False)], "List Bullet")
    para([("All three. ", True), ("Read only your slides below. Your lines are also in the speaker notes of the Google Slides deck.", False)], "List Bullet")
    para([("Timing. ", True), ("12 minutes is a hard stop. If you are behind at the demo, skip make demo.", False)], "List Bullet")
    doc.add_heading("Who does what", 2)
    table = doc.add_table(rows=1, cols=4)
    table.style = "Light Grid Accent 1"
    for cell, text in zip(table.rows[0].cells, ("Slide", "Topic", "Who", "Time")):
        cell.text = text
    for n, (title, who, time, _) in enumerate(SLIDES, 1):
        row = table.add_row().cells
        row[0].text, row[1].text, row[2].text, row[3].text = str(n), title, who, time
    para([("Total about 11:35. ", True), ("Connor 6:00, Teo 3:00, Xiaodi 2:35.", False)])
    para([("If Teo is out: ", True), ("Connor takes slides 4 and 5, Xiaodi takes slide 9.", False)])
    para([("If Xiaodi is out: ", True), ("Teo takes slide 10, Connor takes 11 and 12.", False)])
    doc.add_heading("Before class: set up the laptop (5 minutes)", 2)
    for kind, text in SETUP:
        para([(text, True)] if kind == "CMD" else [(kind + "  ", True), (text, False)])
    for n, (title, who, time, lines) in enumerate(SLIDES, 1):
        doc.add_heading(f"Slide {n}: {title}", 1)
        para([(f"  {who}  ", True), (f"    about {time}", False)])
        for kind, text in lines:
            if kind == "DO":
                para([("DO  ", True), (text, False)])
            elif kind == "IF":
                para([("IF IT FAILS  ", True), (text, False)])
            else:
                para([("\u201c" + text + "\u201d", False)])
    doc.add_heading("Backup slides", 1)
    for title, hint in BACKUP:
        para([(title + ". ", True), (hint, False)])
    doc.add_heading("If they ask", 1)
    for q, a in QUESTIONS:
        para([(q, True)])
        para([("\u201c" + a + "\u201d", False)])
    doc.save(HERE / "GroupB-final-talk-script.docx")


def build_md():
    out = ["# Final talk script", "", WHEN, "", "| Slide | Topic | Who | Time |", "|---|---|---|---|"]
    out += [f"| {n} | {t} | {w} | {m} |" for n, (t, w, m, _) in enumerate(SLIDES, 1)]
    out += ["", "Total about 11:35. If Teo is out, Connor takes slides 4 and 5 and Xiaodi takes slide 9.", "",
            "## Before class", ""]
    out += [f"- `{text}`" if kind == "CMD" else f"- **{kind}** {text}" for kind, text in SETUP]
    for n, (title, who, time, lines) in enumerate(SLIDES, 1):
        out += ["", f"## Slide {n}: {title}", "", f"**{who}**, about {time}", ""]
        for kind, text in lines:
            out.append(f"- **DO** {text}" if kind == "DO" else f"- **IF IT FAILS** {text}" if kind == "IF" else f"- \"{text}\"")
    out += ["", "## If they ask", ""]
    for q, a in QUESTIONS:
        out += [f"**{q}**", "", f"\"{a}\"", ""]
    (HERE / "script.md").write_text("\n".join(out) + "\n", encoding="utf-8")


def main(folder):
    pictures = sorted(Path(folder).glob("s-*.png"))
    if len(pictures) != len(SLIDES) + len(BACKUP):
        sys.exit(f"expected {len(SLIDES) + len(BACKUP)} slide pictures, found {len(pictures)}")
    build_pptx(pictures)
    build_docx()
    build_md()
    words = sum(len(t.split()) for _, _, _, ls in SLIDES for k, t in ls if k == "SAY")
    print("wrote the pptx, the docx and script.md;", words, "spoken words")


if __name__ == "__main__":
    main(sys.argv[1])
