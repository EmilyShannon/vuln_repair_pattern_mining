# Vulnerability Repair Pattern Mining

Python package interfaces for the repository's vulnerability-data preparation,
guidance-tree generation and retrieval, LLM-based repair, and patch evaluation.
The package currently wraps the existing implementations so their established
algorithms and result formats remain unchanged. Legacy scripts and import paths
remain available for existing workflows.

## Install

```bash
python -m pip install .
```

Install the optional development and CodeBLEU dependencies with
`python -m pip install '.[dev,codebleu]'`. The package requires Python 3.10+.

## Python API

```python
from vulnrepair.data import PrimeVulLoader
from vulnrepair.data.split import split_dataset

dataset = PrimeVulLoader().load("data/primevul.jsonl")
train_test = split_dataset(dataset.to_frame(), cwe_column="cwe")
```

Data loaders accept the same input formats and column options as the existing
data normalizer. `CVEFixesLoader`, `BigVulLoader`, `PrimeVulLoader`, and
`TitanVulLoader` are named entry points for caller-supplied dataset files; they
do not download data or assume dataset-specific schemas.

The other package interfaces are organized under `vulnrepair.guidance`,
`vulnrepair.retrieval`, `vulnrepair.repair`, and `vulnrepair.evaluation`. For
example, `Repairer` accepts an `LLMClient` and a `RepairRequest`; API keys and
Ollama connection settings continue to use the existing environment variables.

Summary generation is available separately under `vulnrepair.summary`; it is
not invoked automatically by guidance-tree generation. Pass a patch and its
metadata in a `SummaryGenerationRequest`. The generator returns one result per
requested variant, including the generated text, prompt, and token counts when
the provider supplies them:

```python
from vulnrepair.summary import SummaryGenerationRequest, SummaryGenerator

generator = SummaryGenerator(provider="openai", model="gpt-5.1")
summaries = generator.generate(
    SummaryGenerationRequest(
        patch="The patch text...",
        cwe_id="CWE-79",
        commit_message="Validate user input before rendering",
        num_variants=3,
        prompt_mode="semantic",
    )
)
for result in summaries:
    print(result.summary)
```

Supported providers are `openai` and `ollama`; prompt modes are `orig`,
`hybrid`, and `semantic`. The provider's API key or connection settings use the
existing environment variables. Call this API explicitly before tree building
when summaries are needed.

To generate a guidance tree, pass `GuidanceGenerator.generate` a
`GuidanceGenerationRequest`. Its `patches` must be a pandas DataFrame with a
`patch_id` column; `summary` and `patch` columns are also used when present.
`prepare_patches_from_summary_files` converts the existing summary-record format
to this DataFrame shape. `TreeConfig` is available from the public guidance API.
Its fields and defaults are `min_group_size=1`, `max_group_size=6`,
`min_nodes_to_continue=1`, `max_depth=10`, `force_merge_threshold=2`,
`temperature=0.0`, `model="gpt-5"`, `provider="openai"`,
`tree_type="combined"`, and `max_tokens=100000`.

```python
import pandas as pd
from mining.trees.utils.build_tree import prepare_patches_from_summary_files
from vulnrepair.guidance import (
    GuidanceGenerationRequest,
    GuidanceGenerator,
    TreeConfig,
)

summary_records = pd.read_json("data/summaries.jsonl", lines=True)
patches = prepare_patches_from_summary_files(summary_records)

root, nodes, depth = GuidanceGenerator().generate(
    GuidanceGenerationRequest(
        patches=patches,
        config=TreeConfig(
            max_depth=8,
            provider="openai",
            model="gpt-5",
            tree_type="combined",
        ),
        cwe_id="CWE-79",
    )
)
```

The guidance-tree builder retains its existing tree-building behavior and
`(root, nodes, depth)` return format.

Tree leaves preserve their source `cve_id` and `vulnerable_code` when those
fields are available in the input. To check whether public-API retrieval
returns the corresponding CVE node, or includes it in the retrieved path, run:

```bash
python scripts/test_leaf_retrieval.py \
  --trees-dir path/to/tree-root \
  --provider openai \
  --model gpt-5
```

The script recursively checks every `tree.json` under the supplied directory,
prints per-CWE and cumulative accuracy, and writes a detailed
`retrieval_report.json` there by default (`--report` changes the report path).
Misses (the expected CVE was not retrieved) and errors (for example, a failed
request or malformed tree) are reported separately; both count against
accuracy and cause a nonzero exit status. By default, each tree uses an
isolated temporary cache. `--cache-path` can be supplied for persistent,
per-tree caches.

To run the same check for every CVE-bearing node across all `tree.json` files
under `scripts/artifacts/primevul_train`, use:

```bash
python scripts/check_tree_directory_retrieval.py \
  --provider openai \
  --model gpt-5
```

The directory script reads each node's `vulnerable_code`, creates a
`RetrievalQuery`, and checks whether any node returned by retrieval contains
that node's original CVE ID. It exits nonzero if any check fails or no
CVE-bearing nodes are found. Pass `--tree-dir` to select another directory;
`--cache-dir` enables persistent caches isolated per tree. Without it, each
tree gets a fresh temporary cache.

## Command line

The `vulnrepair-data`, `vulnrepair-guidance`, and `vulnrepair-repair` commands
expose the existing script arguments. `vulnrepair-evaluate --input RESULTS.csv`
calculates the existing metrics from a results file and can write the overall
summary with `--output SUMMARY.json`. The original script/module entry points
remain supported. Experiment data and generated artifacts are intentionally
not included in the Python package.

To run summary generation followed by per-CWE guidance-tree generation on the
cleaned PrimeVul training CSV, configure the selected provider's credentials
(`OPENAI_API_KEY` for OpenAI, or the existing Ollama connection settings) and
run:

```bash
python scripts/generate_summaries_and_trees.py \
  --provider openai \
  --model gpt-5.1 \
  --tree-provider openai \
  --tree-model gpt-5
```

By default this processes all usable rows and CWE IDs in
`data/extracted/primevul_train_cleaned_final.csv`, generates one summary per
row, and writes summary JSONL files under
`mining/summaries/primevul_train/{summary-provider}/{summary-model}` and
tree/guidance artifacts under
`mining/trees/primevul_train/{tree-provider}/{tree-model}`. The input is
streamed in chunks; `--max-examples` and repeatable `--cwe CWE-...` options are
available for bounded runs. Summary and tree generation both make provider API
calls, so a full run can take substantial time and incur provider charges. Use
`--help` to see all options.

To run the configured model bank through summary generation, tree building,
and retrieval, passing the maximum number of source examples on the command
line, run:

```bash
bash scripts/run_full_retireval_pipeline.sh 20
```

The model banks are configured near the top of the shell script. By default,
the same bank is tested independently for summary generation, tree building,
and retrieval; `top_k` values 1 and 3 are tested for retrieval. The workflow
generates each summary dataset once, builds each summary/tree-model combination
once from those saved summaries, then reuses each tree set for every retrieval
model and `top_k` combination. Outputs are isolated under unique run folders,
and retrieval reports record the summary, tree, and retrieval model selections.
Use a smaller `max_examples` value for quick checks.

Clustering code is not part of the new package surface.
