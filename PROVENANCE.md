# Provenance

Source directory:

- `/home/liuqingyu/PatchEval/mas_patch_postprocess_20260624`

This package captures the repair-agent candidate contract plus the source-only MAS postprocess harness used for the reported `Strict Pass Rate 41.30%` row. The historical score below was produced by running the postprocess harness over candidate patches from `glm52_newkey_all_20260618_131328`, then official PatchEval evaluation over two shards:

| Shard | Cases | Strict success | Strict rate | PoC-only success | PoC-only rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `mas_glm52_applyfail83_sourceonly_v3_20260625_140810` | 83 | 29 | 34.94% | 30 | 36.14% |
| `mas_glm52_remaining147_sourceonly_v3_20260625_164908` | 147 | 66 | 44.90% | 69 | 46.94% |
| Combined | 230 | 95 | 41.30% | 99 | 43.04% |

Included evidence:

- `provenance/evaluation_results/mas_glm52_applyfail83_sourceonly_v3_20260625_140810/summary_report.txt`
- `provenance/evaluation_results/mas_glm52_remaining147_sourceonly_v3_20260625_164908/summary_report.txt`

Boundary note:

- This package now includes an executable complete `repair -> postprocess -> eval` wrapper.
- It still does not include the later `strict4130_pocfail130_latestmas_glm52_newkey_mw20_eval20_t3600_20260701_173820` tree. That later tree includes knowledge/testcase/reproduction stages and is intentionally out of scope.
