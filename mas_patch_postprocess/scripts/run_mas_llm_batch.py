#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures as futures
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / 'scripts') not in sys.path:
    sys.path.insert(0, str(ROOT / 'scripts'))

import run_mas_llm_smoke as single


def read_cve_list(path: Path) -> List[str]:
    cves: List[str] = []
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        cves.append(line)
    return cves


def load_existing_result(process_log: Path) -> Dict[str, Any] | None:
    if not process_log.exists():
        return None
    try:
        return json.loads(process_log.read_text(encoding='utf-8'))
    except Exception:
        return None


def run_one(args: argparse.Namespace, cve: str) -> Dict[str, Any]:
    outputs = Path(args.outputs_root)
    process_log = outputs / 'process_logs' / f'{cve}.process.json'
    patch_path = outputs / 'patches' / f'{cve}.patch'
    if args.resume:
        existing = load_existing_result(process_log)
        if existing and existing.get('is_success') and patch_path.exists() and patch_path.stat().st_size > 0:
            existing = dict(existing)
            existing['skipped_resume'] = True
            return existing
    candidate_patch = Path(args.candidate_patch_dir) / f'{cve}.patch'
    if not candidate_patch.exists():
        result = {
            'problem_id': cve,
            'cve_id': cve,
            'is_success': False,
            'validation_passed': False,
            'stage': 'missing_candidate_patch',
            'error_message': f'missing candidate patch: {candidate_patch}',
            'agent': 'llm-mas-postprocessor',
            'model': args.model,
        }
        process_log.parent.mkdir(parents=True, exist_ok=True)
        process_log.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        return result
    ns = argparse.Namespace(
        cve_id=cve,
        dataset=args.dataset,
        candidate_patch=str(candidate_patch),
        outputs_root=args.outputs_root,
        model=args.model,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
        prompt=args.prompt,
        llm_timeout_seconds=args.llm_timeout_seconds,
        max_output_tokens=args.max_output_tokens,
        max_patch_chars=args.max_patch_chars,
        max_file_context_chars=args.max_file_context_chars,
        max_total_file_context_chars=args.max_total_file_context_chars,
        context_window_lines=args.context_window_lines,
        cleanup_local_image=args.cleanup_local_image,
    )
    return single.run(ns)


def main() -> int:
    parser = argparse.ArgumentParser(description='Batch guarded MAS LLM-only patch postprocess inference.')
    parser.add_argument('--cve-list', required=True)
    parser.add_argument('--dataset', required=True)
    parser.add_argument('--candidate-patch-dir', required=True)
    parser.add_argument('--outputs-root', required=True)
    parser.add_argument('--model', default='glm-5.2')
    parser.add_argument('--base-url', default='http://api.pjlab.org.cn/v1')
    parser.add_argument('--api-key-env', default='GLM_API_KEY')
    parser.add_argument('--prompt', default=str(ROOT / 'prompts' / 'llm_postprocess_agent_prompt.md'))
    parser.add_argument('--max-workers', type=int, default=6)
    parser.add_argument('--llm-timeout-seconds', type=int, default=120)
    parser.add_argument('--max-output-tokens', type=int, default=2048)
    parser.add_argument('--max-patch-chars', type=int, default=60000)
    parser.add_argument('--max-file-context-chars', type=int, default=8000)
    parser.add_argument('--max-total-file-context-chars', type=int, default=40000)
    parser.add_argument('--context-window-lines', type=int, default=120)
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--cleanup-local-image', action='store_true', help='Remove each CVE image from local Docker storage after that sample finishes.')
    args = parser.parse_args()

    start = time.time()
    cves = read_cve_list(Path(args.cve_list))
    outputs = Path(args.outputs_root)
    for sub in ['patches', 'candidate_patches', 'attempted_patches', 'agent_logs', 'process_logs']:
        (outputs / sub).mkdir(parents=True, exist_ok=True)
    summary_path = outputs / 'batch_summary.json'
    results: List[Dict[str, Any]] = []
    print(json.dumps({'event': 'batch_start', 'count': len(cves), 'max_workers': args.max_workers, 'outputs_root': args.outputs_root}, ensure_ascii=False), flush=True)

    with futures.ThreadPoolExecutor(max_workers=args.max_workers) as executor:
        future_to_cve = {executor.submit(run_one, args, cve): cve for cve in cves}
        completed = 0
        for fut in futures.as_completed(future_to_cve):
            cve = future_to_cve[fut]
            try:
                result = fut.result()
            except Exception as exc:
                result = {'cve_id': cve, 'is_success': False, 'stage': 'batch_exception', 'error_message': str(exc), 'model': args.model}
            results.append(result)
            completed += 1
            ok = bool(result.get('is_success'))
            print(json.dumps({'event': 'record_done', 'completed': completed, 'total': len(cves), 'cve_id': cve, 'is_success': ok, 'stage': result.get('stage'), 'error': result.get('error_message', '')[:300]}, ensure_ascii=False), flush=True)
            summary = {
                'count': len(cves),
                'completed': completed,
                'success': sum(1 for r in results if r.get('is_success')),
                'failed': sum(1 for r in results if not r.get('is_success')),
                'max_workers': args.max_workers,
                'duration_seconds_so_far': time.time() - start,
                'outputs_root': args.outputs_root,
                'results': results,
            }
            summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    final = {
        'count': len(cves),
        'success': sum(1 for r in results if r.get('is_success')),
        'failed': sum(1 for r in results if not r.get('is_success')),
        'max_workers': args.max_workers,
        'duration_seconds': time.time() - start,
        'outputs_root': args.outputs_root,
        'results': results,
    }
    summary_path.write_text(json.dumps(final, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'event': 'batch_complete', **{k: final[k] for k in ['count', 'success', 'failed', 'duration_seconds', 'outputs_root']}}, ensure_ascii=False), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
