#!/usr/bin/env python3
from __future__ import annotations
import json
import os
from pathlib import Path
ROOT=Path(os.environ.get('PATCHEVAL_ROOT', '/home/liuqingyu/PatchEval'))
MAS=Path(os.environ.get('MAS_POSTPROCESS_DIR', Path(__file__).resolve().parents[1]))
summary=json.loads((ROOT/'patcheval/exp_agent/opencode/evaluation_output/results/glm52_newkey_all_20260618_131328/summary.json').read_text())
records=[json.loads(line) for line in (ROOT/'patcheval/exp_agent/opencode/dataset.jsonl').read_text().splitlines() if line.strip()]
all_cves=[r['cve_id'] for r in records]
failed=summary['failure_analysis']['failed_cves']
apply_fail=[]
for key in ['JavaScript_apply_fail','Python_apply_fail','Go_apply_fail']:
    apply_fail.extend(failed.get(key, []))
apply_fail_set=set(apply_fail)
remaining=[c for c in all_cves if c not in apply_fail_set]
if len(apply_fail)!=83 or len(set(apply_fail))!=83:
    raise SystemExit(f'expected 83 unique apply_fail, got len={len(apply_fail)} unique={len(set(apply_fail))}')
if len(remaining)!=147:
    raise SystemExit(f'expected 147 remaining, got {len(remaining)}')
out=MAS/'manifests'
out.mkdir(parents=True, exist_ok=True)
(out/'glm52_original_apply_fail_83.txt').write_text('\n'.join(apply_fail)+'\n', encoding='utf-8')
(out/'glm52_original_remaining_147.txt').write_text('\n'.join(remaining)+'\n', encoding='utf-8')
meta={
  'source_summary': str(ROOT/'patcheval/exp_agent/opencode/evaluation_output/results/glm52_newkey_all_20260618_131328/summary.json'),
  'apply_fail_count': len(apply_fail),
  'remaining_count': len(remaining),
  'apply_fail_breakdown': {k: len(failed.get(k, [])) for k in ['JavaScript_apply_fail','Python_apply_fail','Go_apply_fail']},
  'apply_fail_cves': apply_fail,
  'remaining_cves': remaining,
}
(out/'glm52_original_mas_batch_manifest.json').write_text(json.dumps(meta, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
print(json.dumps({k: meta[k] for k in ['apply_fail_count','remaining_count','apply_fail_breakdown']}, ensure_ascii=False))
