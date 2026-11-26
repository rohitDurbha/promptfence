# promptfence roadmap

## Live link

https://huggingface.co/spaces/rohitdurbha/promptfence

The demo runs the full rule set in the browser as a static Hugging Face Space.
No model call and no API key are needed. GitHub CI deploys an updated version
whenever the rules or the page source change.

## Bugs found on the live site

- The meta description in `web/index.html` said "12 named rules" when the
  actual count was 14 rules (11 input, 3 output). Fixed in the commit that
  added PF012, bringing the total to 15 and updating the description.
- No automatic redeploy to Hugging Face on push — the Space must be re-uploaded
  manually with `scripts/deploy_space.py`. Item 2 below tracks automating this.

## Work items

1. **PF012 prompt-template injection** (done, November 2026)
   Added detection for ChatML tokens (`<|im_start|>`, `<|im_end|>`) and LLaMA
   instruction markers (`[INST]`, `[/INST]`). These tokens are model
   infrastructure that has no place in untrusted input or retrieved documents,
   and their presence signals an attempt to inject a fake conversation turn.
   Source: InjecAgent (Zhan et al., ACL 2024), OWASP LLM Top 10 LLM01.

2. **Automatic redeploy to Hugging Face on push**
   The CI workflow currently does not push to the HF Space after a successful
   run. Extend `.github/workflows/ci.yml` to run `scripts/deploy_space.py`
   after the parity check passes, using `HF_TOKEN` as a repository secret.
   The Space is static so the upload is fast.

3. **French and Spanish rule variants for PF001 and PF003**
   The deepset corpus is partly multilingual. Adding French and Spanish variants
   of the most common instruction-override phrases would let the rules catch
   injections that the current English-and-German set misses without touching
   false-positive rate on the benign split.

4. **Small text classifier for paraphrase attacks**
   The 33% detection rate on the held-out test split is the honest ceiling for
   regex. The remaining 40 misses are almost all paraphrases. A small TF-IDF or
   distilBERT classifier trained on the deepset training split and evaluated
   separately on the held-out split is the natural next layer. Deployment still
   needs to work without a model call in the browser, so this would run
   server-side only, behind an optional flag.

5. **InjecAgent offline evaluation**
   The harness already supports `--source injecagent`, but the data file must
   be downloaded manually from the InjecAgent GitHub repository. Add a download
   helper to `benchmarks/loaders.py` and a weekly CI run so the score against
   indirect-injection tool-use attacks stays visible.

## Needs Rohit

- **HF_TOKEN** as a GitHub Actions secret in this repository. Once it exists,
  item 2 above can automate the Space deploy on every push, so the live demo
  always reflects the latest rules without a manual upload step.
