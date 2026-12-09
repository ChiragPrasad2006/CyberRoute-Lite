# Graph Report - CyberRoute-Lite  (2026-12-10)

## Corpus Check
- 4 files · ~1,140 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 5 file(s) not represented in the graph (top: .csv 2, (none) 1, .db 1)

## Summary
- 39 nodes · 68 edges · 8 communities (0 shown, 8 thin omitted)
- Extraction: 94% EXTRACTED · 6% INFERRED · 0% AMBIGUOUS · INFERRED: 4 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `b69ceac8`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- train_model.py
- db_init.py
- _compute_rates
- build_dataset
- generate_dataset.py
- _generate_dos
- _generate_portscan
- README.md

## God Nodes (most connected - your core abstractions)
1. `build_dataset()` - 9 edges
2. `_compute_rates()` - 8 edges
3. `_generate_benign()` - 8 edges
4. `_generate_dos()` - 8 edges
5. `_generate_portscan()` - 8 edges
6. `_generate_bruteforce()` - 8 edges
7. `_random_ips()` - 6 edges
8. `init_db()` - 4 edges
9. `main()` - 4 edges
10. `main()` - 3 edges

## Surprising Connections (you probably didn't know these)
- `build_dataset()` --indirect_call--> `_generate_dos()`  [INFERRED]
  cyberroute_lite/generate_dataset.py → cyberroute_lite/generate_dataset.py  _Bridges community 5 → community 3_
- `build_dataset()` --indirect_call--> `_generate_portscan()`  [INFERRED]
  cyberroute_lite/generate_dataset.py → cyberroute_lite/generate_dataset.py  _Bridges community 6 → community 3_
- `build_dataset()` --indirect_call--> `_generate_bruteforce()`  [INFERRED]
  cyberroute_lite/generate_dataset.py → cyberroute_lite/generate_dataset.py  _Bridges community 2 → community 3_
- `_generate_bruteforce()` --calls--> `_random_ips()`  [EXTRACTED]
  cyberroute_lite/generate_dataset.py → cyberroute_lite/generate_dataset.py  _Bridges community 5 → community 2_
- `_generate_portscan()` --calls--> `_random_ips()`  [EXTRACTED]
  cyberroute_lite/generate_dataset.py → cyberroute_lite/generate_dataset.py  _Bridges community 5 → community 6_

## Import Cycles
- None detected.

## Communities (8 total, 8 thin omitted)

## Knowledge Gaps
- **8 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `_compute_rates()` connect `_compute_rates` to `build_dataset`, `generate_dataset.py`, `_generate_dos`, `_generate_portscan`?**
  _High betweenness centrality (0.103) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `build_dataset()` (e.g. with `_generate_benign()` and `_generate_bruteforce()`) actually correct?**
  _`build_dataset()` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Why does `build_dataset()` connect `build_dataset` to `train_model.py`, `_compute_rates`, `generate_dataset.py`, `_generate_dos`, `_generate_portscan`?**
  _High betweenness centrality (0.084) - this node is a cross-community bridge._