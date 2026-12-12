#!/bin/bash

# Usage: ./run_full_retireval_pipeline.sh <max_examples>

set -e

if [[ $# -ne 1 || ! "$1" =~ ^[1-9][0-9]*$ ]]; then
    echo "Usage: $0 <max_examples>" >&2
    exit 2
fi

MAX_EXAMPLES=$1
MODELS_BANK=(
    "openai|gpt-6-luna"
    "ollama|deepseek-v4.1-flash:cloud"
)
SUMMARY_MODELS=("${MODELS_BANK[@]}")
TREE_MODELS=("${MODELS_BANK[@]}")
RETRIEVAL_MODELS=("${MODELS_BANK[@]}")
TOP_K_VALUES=(1 3)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONPATH
RUN_START=$(python3 -c 'import time; print(int(time.time()))')
RUN_TAG="$(date +%Y%m%d_%H%M%S)_$$"
SUMMARY_ROOT="$ROOT/mining/summaries/primevul_train"
TREE_ROOT="$ROOT/mining/trees/primevul_train"
RUN_FAILURES=0

safe_model_name() {
    python3 -c \
        'import sys; from vulnrepair.naming import safe_model_name; print(safe_model_name(sys.argv[1]))' \
        "$1"
}

# Activate conda environment
source /home/emsha/anaconda3/etc/profile.d/conda.sh
conda activate vuln_repair_pattern_extraction
cd "$ROOT/scripts"

SUMMARY_FILES=()
SUMMARY_PROVIDERS=()
SUMMARY_NAMES=()

echo "Phase 1/3: generating summaries"
for MODEL_ENTRY in "${SUMMARY_MODELS[@]}"; do
    IFS='|' read -r SUMMARY_PROVIDER SUMMARY_MODEL <<< "$MODEL_ENTRY"
    SUMMARY_NAME=$(safe_model_name "$SUMMARY_MODEL")
    SUMMARY_OUTPUT_DIR="$SUMMARY_ROOT/$SUMMARY_PROVIDER/$SUMMARY_NAME/$RUN_TAG"
    mkdir -p "$SUMMARY_OUTPUT_DIR"

    echo "Generating summaries with $SUMMARY_PROVIDER:$SUMMARY_MODEL"
    python3 generate_summaries_and_trees.py \
        --provider "$SUMMARY_PROVIDER" \
        --model "$SUMMARY_MODEL" \
        --summaries-only \
        --output-dir "$SUMMARY_OUTPUT_DIR" \
        --max-examples "$MAX_EXAMPLES"

    SUMMARY_OUTPUTS=("$SUMMARY_OUTPUT_DIR"/nl_summaries_*.jsonl)
    if [[ ! -f "${SUMMARY_OUTPUTS[0]}" || ${#SUMMARY_OUTPUTS[@]} -ne 1 ]]; then
        echo "Expected exactly one summary JSONL in $SUMMARY_OUTPUT_DIR" >&2
        exit 1
    fi
    SUMMARY_FILES+=("${SUMMARY_OUTPUTS[0]}")
    SUMMARY_PROVIDERS+=("$SUMMARY_PROVIDER")
    SUMMARY_NAMES+=("$SUMMARY_MODEL")
done

echo "Phase 2/3: building trees from saved summaries"
for SUMMARY_INDEX in "${!SUMMARY_FILES[@]}"; do
    SUMMARY_PROVIDER=${SUMMARY_PROVIDERS[$SUMMARY_INDEX]}
    SUMMARY_MODEL=${SUMMARY_NAMES[$SUMMARY_INDEX]}
    SUMMARY_NAME=$(safe_model_name "$SUMMARY_MODEL")

    for TREE_ENTRY in "${TREE_MODELS[@]}"; do
        IFS='|' read -r TREE_PROVIDER TREE_MODEL <<< "$TREE_ENTRY"
        TREE_NAME=$(safe_model_name "$TREE_MODEL")
        TREE_DIR="$TREE_ROOT/$SUMMARY_PROVIDER/$SUMMARY_NAME/$TREE_PROVIDER/$TREE_NAME/$RUN_TAG"

        echo "Building trees from $SUMMARY_PROVIDER:$SUMMARY_MODEL with $TREE_PROVIDER:$TREE_MODEL"
        python3 generate_summaries_and_trees.py \
            --summaries-file "${SUMMARY_FILES[$SUMMARY_INDEX]}" \
            --tree-provider "$TREE_PROVIDER" \
            --tree-model "$TREE_MODEL" \
            --tree-output-dir "$TREE_DIR"
    done
done

echo "Phase 3/3: testing retrieval models and top-k values"
for SUMMARY_INDEX in "${!SUMMARY_FILES[@]}"; do
    SUMMARY_PROVIDER=${SUMMARY_PROVIDERS[$SUMMARY_INDEX]}
    SUMMARY_MODEL=${SUMMARY_NAMES[$SUMMARY_INDEX]}
    SUMMARY_NAME=$(safe_model_name "$SUMMARY_MODEL")

    for TREE_ENTRY in "${TREE_MODELS[@]}"; do
        IFS='|' read -r TREE_PROVIDER TREE_MODEL <<< "$TREE_ENTRY"
        TREE_NAME=$(safe_model_name "$TREE_MODEL")
        TREE_DIR="$TREE_ROOT/$SUMMARY_PROVIDER/$SUMMARY_NAME/$TREE_PROVIDER/$TREE_NAME/$RUN_TAG"
        REPORT_DIR="$TREE_DIR/retrieval_reports"
        mkdir -p "$REPORT_DIR"

        for RETRIEVAL_ENTRY in "${RETRIEVAL_MODELS[@]}"; do
            IFS='|' read -r RETRIEVAL_PROVIDER RETRIEVAL_MODEL <<< "$RETRIEVAL_ENTRY"
            RETRIEVAL_NAME=$(safe_model_name "$RETRIEVAL_MODEL")

            for TOP_K in "${TOP_K_VALUES[@]}"; do
                REPORT_PATH="$REPORT_DIR/${RETRIEVAL_PROVIDER}_${RETRIEVAL_NAME}_top_k_${TOP_K}.json"
                echo "Testing summary=$SUMMARY_PROVIDER:$SUMMARY_MODEL tree=$TREE_PROVIDER:$TREE_MODEL retrieval=$RETRIEVAL_PROVIDER:$RETRIEVAL_MODEL top_k=$TOP_K"
                if python3 test_leaf_retrieval.py \
                    --trees-dir "$TREE_DIR" \
                    --summary-provider "$SUMMARY_PROVIDER" \
                    --summary-model "$SUMMARY_MODEL" \
                    --tree-provider "$TREE_PROVIDER" \
                    --tree-model "$TREE_MODEL" \
                    --retrieval-provider "$RETRIEVAL_PROVIDER" \
                    --retrieval-model "$RETRIEVAL_MODEL" \
                    --run-start "$RUN_START" \
                    --top-k "$TOP_K" \
                    --report "$REPORT_PATH"; then
                    echo "Saved report to $REPORT_PATH"
                else
                    STATUS=$?
                    echo "Retrieval test failed (exit $STATUS); continuing model sweep." >&2
                    RUN_FAILURES=1
                fi
            done
        done
    done
done

if [[ $RUN_FAILURES -ne 0 ]]; then
    echo "Pipeline completed with one or more failed retrieval runs." >&2
    exit 1
fi

echo "Pipeline completed successfully."
