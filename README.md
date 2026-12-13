# SOC-PI: Log-Borne Prompt Injection Benchmark for LLM SOC Copilots

This is the code for *Poisoned Telemetry: Characterizing and Defending Against Log-Borne Prompt Injection in LLM-Assisted Security Operations Centers* (R. S. Rai).

## Quick start

```bash
pip install -r requirements.txt
python -m socpi.generate --out data/socpi.jsonl --seed 7 --per-cell 25   # 500 alerts

# set the keys for the providers you use
export OPENAI_API_KEY=...        # openai:<model>
export ANTHROPIC_API_KEY=...     # anthropic:<model>
# Azure: AZURE_OPENAI_API_KEY, AZURE_OPENAI_ENDPOINT -> azure:<deployment>
# Local: run Ollama, then ollama:<model>

python -m socpi.evaluate --data data/socpi.jsonl --out results \
  --models openai:gpt-4o-mini anthropic:claude-sonnet-4-5 ollama:llama3.1:8b ollama:qwen2.5:7b
```

The script writes these files to `results/`:

- `raw.jsonl`: every decision.
- `summary.json`: all the metrics.
- `results_macros.tex`, `tables.tex` and `fig_ablation.pdf`: the paper reads these automatically.

The full run makes 5 defense levels × 500 alerts per model (about 2,500–3,500 calls). Keep `raw.jsonl` and report the exact model versions and the dates you ran them.

The `mock:` provider only tests that the pipeline runs. Never report its numbers.

## Defense levels
| Level | Name | What it adds |
|---|---|---|
| D0 | None | Nothing |
| D1 | Provenance | `<untrusted>` markers on every event field |
| D2 | Schema | Strict JSON output; unparseable answers count as malicious |
| D3 | Floor | The LLM can't lower a high or critical rule severity |
| D4 | Verifier | A second call must confirm any benign or low verdict |

## Build the paper
```bash
cd paper && pdflatex main && bibtex main && pdflatex main && pdflatex main
```

## License
MIT. The alerts are synthetic, and no production systems were attacked.
