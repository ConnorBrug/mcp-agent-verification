# docs/final

Final presentation, 8 December 2026 (12 minutes, then questions).

| File | What it is |
|---|---|
| `slides.tex`, `slides.pdf` | The slides. Build with `pdflatex slides.tex` twice. The commit to grade is set in `\gradecommit` at the top. |
| `talk.py` | Who says what on each slide. Running it writes the three files below. |
| `GroupB-final-slides.pptx` | One picture per slide with the speaker notes, for Google Slides. |
| `GroupB-final-talk-script.docx`, `script.md` | The script: checklist, who does what, laptop setup, lines per slide, answers to likely questions. |
| `demo-recording.gif` | Fallback recording of the demo: `make example`, the trace viewer, the checker page, `make demo`. Built by `make_recording.py` from real captures. |

Where the numbers come from: `make example` (the four results and the trace), `make demo` and
`make demo-before` (the results table), `make metrics` (TA, CV), and the result files in
`traces/replay/` written by `make replay-banking`, `make replay-llm`, `make replay-suites`,
`make replay-mcp` and `make baseline`. "18 of 18 traces reproduced" is 1 + 10 + 6 + 1 from those files.
