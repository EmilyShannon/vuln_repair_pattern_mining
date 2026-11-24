#!/bin/bash

# Usage:
# ./run_pipeline.sh <provider> <model> <safe_model_name> <max_examples>

set -e

PROVIDER=$1
MODEL=$2
SAFE_MODEL_NAME=$3
MAX_EXAMPLES=$4

# Activate conda environment
source /home/emsha/anaconda3/etc/profile.d/conda.sh
conda activate vuln_repair_pattern_extraction

# Navigate to project scripts directory
cd ~/projects/vuln_repair_pattern_mining/scripts

# Generate summaries and trees
python3 generate_summaries_and_trees.py \
    --provider "$PROVIDER" \
    --model "$MODEL" \
    --max-examples "$MAX_EXAMPLES"

# Run leaf retrieval tests
python3 test_leaf_retrieval.py \
    --trees-dir "/home/emsha/projects/vuln_repair_pattern_mining/mining/trees/primevul_train/$PROVIDER/$SAFE_MODEL_NAME" \
    --provider "$PROVIDER" \
    --model "$MODEL"

echo "Pipeline completed successfully!"