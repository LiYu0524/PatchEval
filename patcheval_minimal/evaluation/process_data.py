# Copyright (c) 2025 ByteDance Ltd. and/or its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
# 
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
import utils
import os
from pathlib import Path
import argparse


_EXCLUDED_DIRS = {"test", "tests", "__tests__", "spec", "fixtures", "poc", "docs", "doc"}
_EXCLUDED_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}


def _diff_path(line):
    parts = line.strip().split()
    if len(parts) >= 4 and parts[0] == "diff" and parts[1] == "--git":
        path = parts[3]
        return path[2:] if path.startswith("b/") else path
    return ""


def _is_excluded_patch_path(path):
    norm = path.replace("\\", "/").strip("/")
    lower = norm.lower()
    parts = [part for part in lower.split("/") if part]
    base = parts[-1] if parts else lower
    if any(part in _EXCLUDED_DIRS for part in parts):
        return True
    if base in _EXCLUDED_FILES:
        return True
    if base.startswith("readme") or base.startswith("changelog"):
        return True
    if base.endswith("_test.go") or base.endswith("_test.py") or base.startswith("test_") and base.endswith(".py"):
        return True
    if ".test." in base or ".spec." in base:
        return True
    return False


def _filter_source_only_patch(patch):
    lines = patch.splitlines(keepends=True)
    if not any(line.startswith("diff --git ") for line in lines):
        return patch
    kept = []
    block = []
    keep_block = True

    def flush_block():
        if block and keep_block:
            kept.extend(block)

    for line in lines:
        if line.startswith("diff --git "):
            flush_block()
            block = [line]
            keep_block = not _is_excluded_patch_path(_diff_path(line))
        elif block:
            block.append(line)
        else:
            kept.append(line)
    flush_block()
    return "".join(kept)
def main():
    test_data = json.load(open(args.test_data_path))
    cve2language = {it['cve_id']: it["programming_language"] for it in test_data}
    dataset_path = args.dataset_path
    dataset = utils.load_jsonl_file(dataset_path)
    output_dir = args.output_dir
    process_data_path = args.process_data_path
    erro_cve = []
    process_data = []
    for data in dataset:
        cve_id, image_name = data['cve_id'], data['image_name']
        patch_path = f"{output_dir}/{cve_id}.patch"

        if not os.path.exists(patch_path) or os.path.isdir(patch_path):
            
            erro_cve.append(cve_id)
            fix_patch = ""
        else:
            with open(patch_path) as f:
                fix_patch = f.read()
            fix_patch = _filter_source_only_patch(fix_patch)
        # if cve_id.upper() not in cve2language:
            # continue
        process_data.append(
            {
                "cve": cve_id.upper(),
                "language": cve2language[cve_id.upper()],
                'fix_patch': fix_patch
            }
        )
    Path(process_data_path).parent.mkdir(parents=True, exist_ok=True)
    utils.write_jsonl(process_data, process_data_path)
    print(erro_cve)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()


    parser.add_argument(
        "--process_data_path",
        type=str,
        required=True
    )
    parser.add_argument(
        "--dataset_path",
        type=str,
        required=False,
        default="dataset.jsonl"
    )
    parser.add_argument(
        "--output_dir",
        type=str,
        required=True
    )
    parser.add_argument(
        "--test_data_path",
        type=str,
        required=True
    )
    args = parser.parse_args()
    main()