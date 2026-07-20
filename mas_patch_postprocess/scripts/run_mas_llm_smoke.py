#!/usr/bin/env python3
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import logging
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
PACK_ROOT = ROOT.parent
LOCAL_PATCHEVAL_DIR = PACK_ROOT / 'patcheval_minimal'
PATCH_EVAL = Path(os.environ.get('PATCHEVAL_ROOT', '/home/liuqingyu/PatchEval'))
OPENCODE_DIR = Path(os.environ.get('PATCHEVAL_OPENCODE_DIR', str(PATCH_EVAL / 'patcheval' / 'exp_agent' / 'opencode')))


def _place_sys_path(path: Path, index: int) -> None:
    value = str(path)
    sys.path[:] = [item for item in sys.path if item != value]
    sys.path.insert(index, value)


_place_sys_path(LOCAL_PATCHEVAL_DIR, 0)
if OPENCODE_DIR != LOCAL_PATCHEVAL_DIR:
    _place_sys_path(OPENCODE_DIR, 1)

from patcheval.dataset import load_dataset
from patcheval.docker_utils import pull_image_with_retry, run_work_container_no_mount, stop_container
try:
    from patcheval import sandbox_api_client
except Exception:  # pragma: no cover - optional runtime adapter
    sandbox_api_client = None  # type: ignore[assignment]

LOGGER = logging.getLogger('mas-llm-smoke')
DOC_SUFFIXES = ('.md', '.rst', '.txt', '.adoc')
BINARY_SUFFIXES = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.lock', '.sum')
HUNK_HEADER_RE = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$')
TAG_RE_TEMPLATE = r'<{tag}>(.*?)</{tag}>'


def remove_local_image(image_name: str, logger: logging.Logger) -> bool:
    from patcheval.docker_image_cache import remove_local_image as _remove_local_image

    return _remove_local_image(image_name, logger=logger)


def docker_exec(container_id: str, args: Sequence[str], *, input_text: Optional[str] = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    if str(container_id).startswith('sandbox://') and sandbox_api_client is not None:
        command = ' '.join(shlex.quote(str(arg)) for arg in args)
        if input_text is not None:
            import base64
            encoded = base64.b64encode(input_text.encode('utf-8')).decode('ascii')
            command = f"base64 -d <<'PATCHEVAL_STDIN' | {command}\n{encoded}\nPATCHEVAL_STDIN"
        rc, stdout, stderr = sandbox_api_client.exec_shell(container_id, command, timeout=max(timeout, 180))
        return subprocess.CompletedProcess(args=list(args), returncode=rc, stdout=stdout, stderr=stderr)
    return subprocess.run(['docker', 'exec', '-i', container_id, *args], input=input_text, text=True, capture_output=True, timeout=timeout)


def docker_cp_text(container_id: str, content: str, dest_path: str) -> None:
    if str(container_id).startswith('sandbox://') and sandbox_api_client is not None:
        sandbox_api_client.write_file(container_id, dest_path, content)
        return
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', delete=False) as fh:
        fh.write(content)
        tmp_name = fh.name
    try:
        subprocess.run(['docker', 'cp', tmp_name, f'{container_id}:{dest_path}'], check=True, capture_output=True, text=True, timeout=60)
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def split_diff_blocks(patch: str) -> List[str]:
    blocks: List[str] = []
    current: List[str] = []
    for line in patch.splitlines():
        if line.startswith('diff --git '):
            if current:
                blocks.append('\n'.join(current).rstrip() + '\n')
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append('\n'.join(current).rstrip() + '\n')
    if not blocks and patch.strip():
        return [patch.strip() + '\n']
    return blocks


def path_from_block(block: str) -> str:
    for line in block.splitlines():
        if line.startswith('+++ '):
            path = line[4:].strip()
            if path == '/dev/null':
                continue
            return re.sub(r'^[ab]/', '', path)
    match = re.search(r'^diff --git a/(.*?) b/(.*?)$', block, re.M)
    if match:
        return match.group(2)
    return ''


def is_nonproduction_path(path: str) -> bool:
    lower = path.lower()
    name = Path(lower).name
    parts = set(Path(lower).parts)
    blocked_parts = {
        'test', 'tests', '__tests__', 'spec', 'specs', 'poc', 'pocs', 'exploit', 'exploits',
        'fixtures', 'testdata', 'snapshot', 'snapshots', 'docs', 'doc', 'examples', 'example',
        'demo', 'demos', 'benchmark', 'benchmarks', '.github'
    }
    if parts & blocked_parts:
        return True
    if name.endswith('_test.go') or (name.startswith('test_') and name.endswith('.py')) or name.endswith('_test.py'):
        return True
    if name.endswith(('.test.js', '.spec.js', '.test.ts', '.spec.ts', '.test.tsx', '.spec.tsx')):
        return True
    if 'poc' in name or 'exploit' in name:
        return True
    if name in {'readme', 'readme.md', 'changelog', 'changelog.md', 'changes.md'}:
        return True
    if lower.endswith(DOC_SUFFIXES) or lower.endswith(BINARY_SUFFIXES):
        return True
    return False


def normalize_unified_diff(text: str) -> str:
    raw_lines = [line.rstrip('\r') for line in text.strip().splitlines()]
    lines = [line for line in raw_lines if not line.strip().startswith('```')]
    normalized: List[str] = []
    hunk_header: Optional[re.Match[str]] = None
    hunk_body: List[str] = []

    def flush_hunk() -> None:
        nonlocal hunk_header, hunk_body
        if hunk_header is None:
            return
        old_start = hunk_header.group(1)
        new_start = hunk_header.group(3)
        suffix = hunk_header.group(5) or ''
        new_file_hunk = old_start == '0'
        delete_file_hunk = new_start == '0'
        old_count = 0
        new_count = 0
        fixed_body: List[str] = []
        for body_line in hunk_body:
            if body_line == '':
                if new_file_hunk:
                    line = '+'
                elif delete_file_hunk:
                    line = '-'
                else:
                    line = ' '
            else:
                line = body_line
            if line[0] not in ' +-\\':
                if new_file_hunk:
                    line = '+' + line
                elif delete_file_hunk:
                    line = '-' + line
                else:
                    line = ' ' + line
            fixed_body.append(line)
            if line.startswith('\\'):
                continue
            if line[0] in ' -':
                old_count += 1
            if line[0] in ' +':
                new_count += 1
        normalized.append(f'@@ -{old_start},{old_count} +{new_start},{new_count} @@{suffix}')
        normalized.extend(fixed_body)
        hunk_header = None
        hunk_body = []

    for line in lines:
        match = HUNK_HEADER_RE.match(line)
        if match:
            flush_hunk()
            hunk_header = match
            hunk_body = []
            continue
        if hunk_header is not None and line.startswith('diff --git '):
            flush_hunk()
            normalized.append(line)
            continue
        if hunk_header is not None:
            hunk_body.append(line)
        else:
            normalized.append(line)
    flush_hunk()
    cleaned = '\n'.join(normalized).strip()
    return cleaned + ('\n' if cleaned else '')

def source_only_candidate(original_patch: str, *, normalize: bool = True) -> Tuple[str, List[str], List[str]]:
    kept: List[str] = []
    kept_paths: List[str] = []
    removed_paths: List[str] = []
    for block in split_diff_blocks(original_patch):
        path = path_from_block(block)
        if is_nonproduction_path(path):
            removed_paths.append(path)
        else:
            kept.append(block)
            kept_paths.append(path)
    # Preserve git-diff block boundaries. Adding an extra blank line between
    # blocks can be misread as hunk context by normalize_unified_diff().
    candidate = ''.join(kept).strip() + ('\n' if kept else '')
    if candidate and normalize:
        candidate = normalize_unified_diff(candidate)
    return candidate, kept_paths, removed_paths


def patch_hunk_locations(patch: str) -> Dict[str, List[int]]:
    locations: Dict[str, List[int]] = {}
    current_path = ''
    for line in patch.splitlines():
        if line.startswith('diff --git '):
            match = re.search(r'^diff --git a/(.*?) b/(.*?)$', line)
            current_path = match.group(2) if match else ''
            continue
        match = HUNK_HEADER_RE.match(line)
        if match and current_path and not is_nonproduction_path(current_path):
            old_start = int(match.group(1))
            if old_start > 0:
                locations.setdefault(current_path, []).append(old_start)
    return locations


def apply_error_locations(error_text: str) -> Dict[str, List[int]]:
    locations: Dict[str, List[int]] = {}
    for match in re.finditer(r'^error: patch failed: (.*?):(\d+)$', error_text, flags=re.M):
        path = match.group(1)
        if path and not is_nonproduction_path(path):
            locations.setdefault(path, []).append(int(match.group(2)))
    return locations


def merge_windows(points: List[int], window_lines: int) -> List[Tuple[int, int]]:
    if not points:
        return [(1, window_lines)]
    windows: List[Tuple[int, int]] = []
    radius = max(10, window_lines // 2)
    for point in sorted(set(p for p in points if p > 0)):
        start = max(1, point - radius)
        end = point + radius
        if windows and start <= windows[-1][1] + 10:
            windows[-1] = (windows[-1][0], max(windows[-1][1], end))
        else:
            windows.append((start, end))
    return windows


def collect_file_context(
    container_id: str,
    work_dir: str,
    paths: List[str],
    max_chars_per_file: int,
    total_limit: int,
    apply_error: str = '',
    source_patch: str = '',
    window_lines: int = 120,
) -> str:
    error_points = apply_error_locations(apply_error)
    hunk_points = patch_hunk_locations(source_patch)
    chunks: List[str] = []
    used = 0
    for path in paths:
        if not path or is_nonproduction_path(path):
            continue
        points = list(error_points.get(path, [])) + list(hunk_points.get(path, []))
        windows = merge_windows(points, window_lines)
        file_chunks: List[str] = []
        file_used = 0
        exists_cmd = f'cd {shlex.quote(work_dir)} && test -f {shlex.quote(path)}'
        exists = docker_exec(container_id, ['bash', '-lc', exists_cmd], timeout=30).returncode == 0
        if not exists:
            file_chunks.append(f'--- {path} (missing or new file in current checkout) ---\n')
        else:
            for start_line, end_line in windows:
                range_expr = f'{start_line},{end_line}p'
                cmd = f'cd {shlex.quote(work_dir)} && sed -n {shlex.quote(range_expr)} {shlex.quote(path)}'
                result = docker_exec(container_id, ['bash', '-lc', cmd], timeout=60)
                content = result.stdout or ''
                if not content:
                    continue
                section = f'--- {path} (lines {start_line}-{end_line}) ---\n{content}'
                if file_used + len(section) > max_chars_per_file:
                    remaining = max(0, max_chars_per_file - file_used)
                    if remaining > 200:
                        file_chunks.append(section[:remaining] + '\n[context truncated for this file]\n')
                    break
                file_chunks.append(section)
                file_used += len(section)
        chunk = '\n'.join(file_chunks).rstrip() + '\n'
        if used + len(chunk) > total_limit:
            break
        chunks.append(chunk)
        used += len(chunk)
    return '\n'.join(chunks)

def render_prompt(template: str, values: Dict[str, str]) -> str:
    rendered = template
    for key, value in values.items():
        rendered = rendered.replace('{{' + key + '}}', value)
    return rendered


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8', errors='replace')).hexdigest()


def build_llm_input_manifest(
    *,
    source_candidate: str,
    source_apply_error: str,
    file_context: str,
    kept_paths: List[str],
    removed_paths: List[str],
    context_window_lines: int,
) -> Dict[str, Any]:
    return {
        'allowed_dynamic_inputs': [
            'cve_id',
            'work_dir',
            'source_only_candidate',
            'source_only_git_apply_error',
            'production_file_context_windows',
            'kept_production_path_names',
            'removed_nonproduction_path_names_only',
        ],
        'forbidden_dynamic_inputs': [
            'original_candidate_patch_full_text',
            'removed_nonproduction_hunk_contents',
            'poc_or_exploit_contents',
            'hidden_tests',
            'evaluation_results',
            'evaluation_logs',
            'strict_eval_success_or_failure',
        ],
        'source_only_candidate_sha256': sha256_text(source_candidate),
        'source_apply_error_sha256': sha256_text(source_apply_error),
        'file_context_sha256': sha256_text(file_context),
        'source_only_candidate_chars': len(source_candidate),
        'source_apply_error_chars': len(source_apply_error),
        'file_context_chars': len(file_context),
        'kept_paths': kept_paths,
        'removed_paths_names_only': removed_paths,
        'context_window_lines': context_window_lines,
        'context_policy': 'source_only_apply_error_windows_no_eval_feedback',
    }


def normalize_base_url(base_url: str) -> str:
    base = base_url.strip().rstrip('/')
    if base.endswith('/models'):
        base = base[:-7]
    return base


def call_llm(base_url: str, model: str, api_key: str, prompt: str, *, timeout: int, max_tokens: int) -> str:
    if not api_key:
        raise RuntimeError('missing API key; set the selected api-key env var')
    url = normalize_base_url(base_url) + '/chat/completions'
    payload = {
        'model': model,
        'messages': [
            {'role': 'system', 'content': 'You are a narrow patch postprocessor. Do not solve vulnerabilities from scratch. Return only the requested XML blocks.'},
            {'role': 'user', 'content': prompt},
        ],
        'temperature': 0,
        'max_tokens': max_tokens,
        'chat_template_kwargs': {'enable_thinking': False},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'Authorization': f'Bearer {api_key}'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as exc:
        err = exc.read().decode('utf-8', errors='replace')[:2000]
        raise RuntimeError(f'LLM HTTP {exc.code}: {err}') from exc
    data = json.loads(body)
    try:
        message = data['choices'][0]['message']
        content = message.get('content') or ''
        if not content and message.get('reasoning'):
            content = message.get('reasoning') or ''
        return content
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise RuntimeError(f'unexpected LLM response shape: {body[:2000]}') from exc


def extract_tag(text: str, tag: str) -> str:
    match = re.search(TAG_RE_TEMPLATE.format(tag=re.escape(tag)), text, flags=re.S | re.I)
    if match:
        return match.group(1).strip()
    return ''


def extract_patch_from_response(response: str) -> Tuple[str, str]:
    report = extract_tag(response, 'postprocess_report')
    patch = extract_tag(response, 'final_patch')
    if not patch:
        cleaned = '\n'.join(line for line in response.splitlines() if not line.strip().startswith('```'))
        idx = cleaned.find('diff --git ')
        patch = cleaned[idx:].strip() if idx >= 0 else ''
    return normalize_unified_diff(patch), report


def reset_worktree(container_id: str, work_dir: str, timeout: int = 120) -> Tuple[bool, str]:
    cmd = f'cd {shlex.quote(work_dir)} && git reset --hard HEAD >/dev/null && git clean -fd >/dev/null'
    result = docker_exec(container_id, ['bash', '-lc', cmd], timeout=timeout)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def apply_patch_in_container(container_id: str, work_dir: str, patch_text: str, patch_path: str) -> Tuple[bool, str, str]:
    docker_cp_text(container_id, patch_text, patch_path)
    check_cmd = f'cd {shlex.quote(work_dir)} && git apply --check --whitespace=nowarn {shlex.quote(patch_path)}'
    check = docker_exec(container_id, ['bash', '-lc', check_cmd], timeout=120)
    if check.returncode == 0:
        apply_cmd = f'cd {shlex.quote(work_dir)} && git apply --whitespace=nowarn {shlex.quote(patch_path)}'
        applied = docker_exec(container_id, ['bash', '-lc', apply_cmd], timeout=120)
        if applied.returncode == 0:
            return True, 'applied', 'direct'
        return False, (applied.stdout + applied.stderr).strip(), 'direct'

    direct_error = (check.stdout + check.stderr).strip()
    three_way_cmd = f'cd {shlex.quote(work_dir)} && git apply --3way --whitespace=nowarn {shlex.quote(patch_path)}'
    three_way = docker_exec(container_id, ['bash', '-lc', three_way_cmd], timeout=180)
    if three_way.returncode == 0:
        msg = (three_way.stdout + three_way.stderr).strip() or 'applied with --3way'
        return True, msg, 'three_way'

    three_way_error = (three_way.stdout + three_way.stderr).strip()
    reset_worktree(container_id, work_dir)
    combined = direct_error
    if three_way_error:
        combined = (combined + '\n--- git apply --3way ---\n' + three_way_error).strip()
    return False, combined, 'failed'


def simple_patch_stats(patch_text: str) -> Dict[str, Any]:
    return {
        'bytes': len(patch_text.encode('utf-8')),
        'diff_files': patch_text.count('diff --git '),
        'added_lines': sum(1 for line in patch_text.splitlines() if line.startswith('+') and not line.startswith('+++')),
        'removed_lines': sum(1 for line in patch_text.splitlines() if line.startswith('-') and not line.startswith('---')),
    }


def load_record(dataset_path: Path, cve_id: str):
    records = load_dataset(dataset_path, include_ids={cve_id})
    if len(records) != 1:
        raise RuntimeError(f'expected one record for {cve_id}, got {len(records)}')
    return records[0]


def write_jsonl(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a', encoding='utf-8') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.write(json.dumps(obj, ensure_ascii=False) + '\n')
        fh.flush()
        os.fsync(fh.fileno())
        fcntl.flock(fh, fcntl.LOCK_UN)


def run(args: argparse.Namespace) -> Dict[str, Any]:
    start = time.time()
    outputs = Path(args.outputs_root)
    for sub in ['patches', 'candidate_patches', 'attempted_patches', 'agent_logs', 'process_logs']:
        (outputs / sub).mkdir(parents=True, exist_ok=True)
    record = load_record(Path(args.dataset), args.cve_id)
    candidate_patch = Path(args.candidate_patch).read_text(encoding='utf-8', errors='replace')
    source_candidate, kept_paths, removed_paths = source_only_candidate(candidate_patch, normalize=False)
    result: Dict[str, Any] = {
        'problem_id': record.problem_id,
        'cve_id': record.cve_id,
        'is_success': False,
        'validation_passed': False,
        'agent_duration': 0.0,
        'total_duration': 0.0,
        'stage': 'initialization',
        'error_message': '',
        'patch_stats': {},
        'agent': 'llm-mas-postprocessor',
        'model': args.model,
        'base_url': normalize_base_url(args.base_url),
        'candidate_patch_path': str(args.candidate_patch),
        'fixed_candidate_path': '(not materialized in postprocess container; original patch withheld from LLM)',
        'fixed_source_candidate_path': '/workspace/source-only-candidate.patch',
        'fixed_final_path': '/workspace/final-cve-fix.patch',
        'kept_paths_hint': kept_paths,
        'removed_paths_hint': removed_paths,
        'used_source_only_fallback': False,
        'source_only_fallback_allowed': True,
        'patch_source': '',
        'source_apply_error': '',
        'source_apply_mode': '',
        'normalized_source_apply_mode': '',
        'normalized_source_apply_error': '',
        'llm_apply_mode': '',
        'llm_report': '',
        'apply_error': '',
        'diff_check_output': '',
        'attempted_patch_path': '',
        'context_policy': 'source_only_apply_error_windows_no_eval_feedback',
        'cleanup_local_image': bool(getattr(args, 'cleanup_local_image', False)),
        'image_cleanup_output': '',
        'container_cleanup_output': '',
    }
    container_id = ''
    container_name = f'bench.{record.problem_id}.mas_llm_postprocess_smoke.work'
    sem = threading.Semaphore(1)
    prompt = ''
    llm_response = ''
    try:
        result['stage'] = 'docker_pull'
        pull_image_with_retry(record.image_name, sem)
        result['stage'] = 'work_container'
        container_id = run_work_container_no_mount(record.image_name, record.problem_id, sem, 'mas_llm_postprocess_smoke')
        reset_ok, reset_msg = reset_worktree(container_id, record.work_dir, timeout=120)
        if not reset_ok:
            raise RuntimeError(f'failed to reset worktree before postprocess: {reset_msg}')
        docker_cp_text(container_id, source_candidate, '/workspace/source-only-candidate.patch')

        patch_to_apply = ''
        export_source_paths = kept_paths
        if source_candidate.strip():
            result['stage'] = 'apply_source_only_candidate'
            applied, apply_msg, apply_mode = apply_patch_in_container(container_id, record.work_dir, source_candidate, '/workspace/source-only-candidate.patch')
            result['source_apply_mode'] = apply_mode
            if applied:
                patch_to_apply = source_candidate
                result['patch_source'] = 'source_only_candidate'
                result['used_source_only_fallback'] = True
                result['llm_kept_paths'] = kept_paths
                result['llm_removed_paths_by_guard'] = []
            else:
                result['source_apply_error'] = apply_msg
                reset_worktree(container_id, record.work_dir)
                normalized_source_candidate = normalize_unified_diff(source_candidate)
                if normalized_source_candidate.strip() and normalized_source_candidate != source_candidate:
                    docker_cp_text(container_id, normalized_source_candidate, '/workspace/source-only-candidate-normalized.patch')
                    result['stage'] = 'apply_normalized_source_only_candidate'
                    applied, normalized_apply_msg, normalized_apply_mode = apply_patch_in_container(
                        container_id,
                        record.work_dir,
                        normalized_source_candidate,
                        '/workspace/source-only-candidate-normalized.patch',
                    )
                    result['normalized_source_apply_mode'] = normalized_apply_mode
                    if applied:
                        patch_to_apply = normalized_source_candidate
                        result['patch_source'] = 'normalized_source_only_candidate'
                        result['used_source_only_fallback'] = True
                        result['llm_kept_paths'] = kept_paths
                        result['llm_removed_paths_by_guard'] = []
                    else:
                        result['normalized_source_apply_error'] = normalized_apply_msg
                        result['source_apply_error'] = (apply_msg + '\n--- normalized source-only apply ---\n' + normalized_apply_msg).strip()
                        reset_worktree(container_id, record.work_dir)

        if not patch_to_apply:
            file_context = collect_file_context(
                container_id,
                record.work_dir,
                kept_paths,
                args.max_file_context_chars,
                args.max_total_file_context_chars,
                result.get('source_apply_error', ''),
                source_candidate,
                args.context_window_lines,
            )
            prompt_template = Path(args.prompt).read_text(encoding='utf-8')
            source_apply_error = result.get('source_apply_error') or '(source-only candidate was empty or not attempted)'
            llm_values = {
                'CVE_ID': record.cve_id,
                'WORK_DIR': record.work_dir,
                'CANDIDATE_PATCH': '[REDACTED: full candidate patch is intentionally withheld from the LLM; use SOURCE_ONLY_CANDIDATE only]',
                'SOURCE_ONLY_CANDIDATE': source_candidate[:args.max_patch_chars],
                'SOURCE_APPLY_ERROR': source_apply_error,
                'KEPT_PATHS': ', '.join(kept_paths) if kept_paths else '(none)',
                'REMOVED_PATHS': ', '.join(removed_paths) if removed_paths else '(none)',
                'FILE_CONTEXT': file_context,
            }
            prompt = render_prompt(prompt_template, llm_values)
            result['llm_input_policy'] = 'source_only_candidate_no_original_patch_no_eval_feedback'
            result['llm_input_manifest'] = build_llm_input_manifest(
                source_candidate=llm_values['SOURCE_ONLY_CANDIDATE'],
                source_apply_error=source_apply_error,
                file_context=file_context,
                kept_paths=kept_paths,
                removed_paths=removed_paths,
                context_window_lines=args.context_window_lines,
            )
            result['stage'] = 'llm_postprocess'
            agent_start = time.time()
            llm_response = call_llm(
                args.base_url,
                args.model,
                os.environ.get(args.api_key_env, ''),
                prompt,
                timeout=args.llm_timeout_seconds,
                max_tokens=args.max_output_tokens,
            )
            result['agent_duration'] = time.time() - agent_start
            llm_patch, report = extract_patch_from_response(llm_response)
            result['llm_report'] = report
            llm_patch, llm_kept, llm_removed = source_only_candidate(llm_patch)
            result['llm_kept_paths'] = llm_kept
            result['llm_removed_paths_by_guard'] = llm_removed
            patch_to_apply = llm_patch
            attempted_patch_path = outputs / 'attempted_patches' / f'{record.cve_id}.patch'
            attempted_patch_path.write_text(patch_to_apply, encoding='utf-8')
            result['attempted_patch_path'] = str(attempted_patch_path)
            export_source_paths = llm_kept or kept_paths
            if not patch_to_apply.strip():
                raise RuntimeError('LLM postprocessor returned an empty final patch')
            result['stage'] = 'apply_llm_patch'
            applied, apply_msg, apply_mode = apply_patch_in_container(container_id, record.work_dir, patch_to_apply, '/workspace/llm-postprocess.patch')
            result['llm_apply_mode'] = apply_mode
            if not applied:
                result['apply_error'] = apply_msg
                raise RuntimeError(f'LLM final patch did not apply: {apply_msg}')
            result['patch_source'] = 'llm_rebased_patch'

        result['stage'] = 'export_final_patch'
        export_paths = [p for p in export_source_paths if p and not is_nonproduction_path(p)]
        result['export_paths'] = export_paths
        pathspec = ''
        if export_paths:
            pathspec = ' -- ' + ' '.join(shlex.quote(p) for p in export_paths)
        export_cmd = f'cd {shlex.quote(record.work_dir)} && git diff --binary HEAD{pathspec} > /workspace/final-cve-fix.patch && git diff --check{pathspec}'
        diff_check = docker_exec(container_id, ['bash', '-lc', export_cmd], timeout=120)
        result['diff_check_output'] = (diff_check.stdout + diff_check.stderr).strip()
        result['validation_passed'] = diff_check.returncode == 0
        cat = docker_exec(container_id, ['bash', '-lc', 'cat /workspace/final-cve-fix.patch'], timeout=60)
        if cat.returncode != 0:
            raise RuntimeError('failed to read /workspace/final-cve-fix.patch')
        final_patch = cat.stdout
        if not final_patch.strip():
            raise RuntimeError('final patch is empty')
        patch_path = outputs / 'patches' / f'{record.cve_id}.patch'
        patch_path.write_text(final_patch, encoding='utf-8')
        (outputs / 'candidate_patches' / f'{record.cve_id}.patch').write_text(candidate_patch, encoding='utf-8')
        result['patch_path'] = str(patch_path)
        result['patch_stats'] = simple_patch_stats(final_patch)
        result['is_success'] = True
        result['stage'] = 'completed'
    except Exception as exc:
        result['error_message'] = str(exc)
        LOGGER.exception('MAS LLM smoke failed')
    finally:
        if container_id:
            try:
                stop_container(container_name)
            except Exception as cleanup_exc:
                LOGGER.warning('container stop failed: %s', cleanup_exc)
                result['container_cleanup_output'] = f'container stop failed: {cleanup_exc}'
            if not str(container_id).startswith('sandbox://'):
                try:
                    rm = subprocess.run(['docker', 'rm', '-f', container_name], text=True, capture_output=True, timeout=60)
                    rm_output = (rm.stdout + rm.stderr).strip()
                    if rm.returncode == 0:
                        result['container_cleanup_output'] = f'removed container {container_name}'
                    elif 'No such container' in rm_output:
                        result['container_cleanup_output'] = f'container already absent {container_name}'
                    else:
                        result['container_cleanup_output'] = f'container rm failed: {rm_output}'
                        LOGGER.warning('container rm failed: %s', rm_output)
                except Exception as cleanup_exc:
                    result['container_cleanup_output'] = f'container rm failed: {cleanup_exc}'
                    LOGGER.warning('container rm failed: %s', cleanup_exc)
        if getattr(args, 'cleanup_local_image', False):
            try:
                remove_local_image(record.image_name, logger=LOGGER)
                result['image_cleanup_output'] = f'removed local image {record.image_name}'
            except Exception as cleanup_exc:
                result['image_cleanup_output'] = f'image cleanup failed: {cleanup_exc}'
                LOGGER.warning('image cleanup failed: %s', cleanup_exc)
        result['total_duration'] = time.time() - start
        log_parts = [
            '=== PROMPT ===\n', prompt,
            '\n\n=== LLM RESPONSE ===\n', llm_response,
            '\n\n=== RESULT ===\n', json.dumps(result, ensure_ascii=False, indent=2), '\n',
        ]
        (outputs / 'agent_logs' / f'{record.cve_id}.log').write_text(''.join(log_parts), encoding='utf-8')
        write_jsonl(outputs / 'run_index.jsonl', result)
        (outputs / 'process_logs' / f'{record.cve_id}.process.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description='Run one PatchEval MAS LLM-only patch postprocess smoke sample.')
    parser.add_argument('--cve-id', required=True)
    parser.add_argument('--dataset', required=True)
    parser.add_argument('--candidate-patch', required=True)
    parser.add_argument('--outputs-root', required=True)
    parser.add_argument('--model', default='glm-5.2')
    parser.add_argument('--base-url', default='http://api.pjlab.org.cn/v1')
    parser.add_argument('--api-key-env', default='GLM_API_KEY')
    parser.add_argument('--prompt', default=str(ROOT / 'prompts' / 'llm_postprocess_agent_prompt.md'))
    parser.add_argument('--llm-timeout-seconds', type=int, default=180)
    parser.add_argument('--max-output-tokens', type=int, default=2048)
    parser.add_argument('--max-patch-chars', type=int, default=60000)
    parser.add_argument('--max-file-context-chars', type=int, default=8000)
    parser.add_argument('--max-total-file-context-chars', type=int, default=40000)
    parser.add_argument('--context-window-lines', type=int, default=120)
    parser.add_argument('--cleanup-local-image', action='store_true', help='Remove the local Docker image for this CVE after the sample finishes.')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    result = run(args)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get('is_success') else 2


if __name__ == '__main__':
    raise SystemExit(main())
