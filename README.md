# SentnelOps Infrastructure Anomaly Analyzer

A hybrid rule-based + LLM reasoning system for detecting and explaining infrastructure anomalies from resource metrics.

---

## Approach

### Hybrid: Rule Engine + LLM Reasoning

```
Raw Metrics
    ↓
[Rule Engine]  →  structured signals (flags, anomaly type, confidence)
    ↓
[LLM Reasoner] →  human-readable reason + suggested action
    ↓
[JSON Output]
```

The system has two distinct layers:

**1. Rule Engine (deterministic)**
Converts raw numbers into structured signals using empirically-grounded thresholds:

| Condition | Signal |
|---|---|
| cpu_avg < 10% AND cpu_p95 < 20% | `over_provisioned` |
| cpu_avg > 80% OR cpu_p95 > 95% | `under_provisioned` |
| cpu_p95 / cpu_avg > 4.0 | `bursty_workload` |
| memory_avg > 85% | `memory_pressure` |
| All metrics near zero | `idle_zombie` |
| High network + very low CPU | `network_anomaly` |
| internet_facing + identity_attached | security risk flag |

Each corroborating signal boosts confidence additively (capped at 0.97).

**2. LLM Reasoner (Claude)**
Receives the structured signals as context and synthesizes them into:
- A clear, 2-3 sentence `reason` explaining the anomaly in human terms
- A specific, actionable `suggested_action`
- A `security_note` when relevant

The LLM is constrained to use the rule engine's signals — it cannot override the anomaly classification. It only explains it.

---

## Why This Approach?

### Why not pure rules?
Rules handle individual thresholds well but fail at **cross-signal synthesis**. "CPU 4%, memory 91%" is ambiguous — is it a memory leak? A wrong instance type? A crashed process? Rules would fire both `over_provisioned` and `memory_pressure`; only natural language reasoning can explain what those together imply.

### Why not pure ML (e.g. Isolation Forest)?
- No labeled training data available
- Black-box outputs — no natural explanations
- Needs statistical baselines per resource type/size which we don't have
- Overkill for a signal set this small and well-understood

### Why not pure LLM?
- Non-deterministic: the same resource could get different classifications across runs
- Hallucination risk: LLMs can confidently invent thresholds
- Not auditable: hard to trace why a decision was made

### Why Hybrid?
- **Rule engine** provides determinism, auditability, and consistent classification
- **LLM** provides the nuanced, context-aware explanation that rules can't produce
- Mirrors how a real SRE works: look at numbers → understand what they mean together

---

## Anomaly Types

| Type | Description |
|---|---|
| `over_provisioned` | Instance has far more capacity than it uses |
| `under_provisioned` | Instance is saturated — needs more resources |
| `bursty_workload` | Huge gap between avg and peak — spiky, event-driven |
| `memory_pressure` | Memory critically high — OOM risk |
| `network_anomaly` | High network with low CPU — unusual, possibly malicious |
| `idle_zombie` | All metrics near zero — unused resource |

---

## Confidence Scoring

Confidence is calculated deterministically in the rule engine:

```
base = 0.5 if anomalous else 0.3
confidence = min(base + Σ(signal_boosts), 0.97)
```

Signal boosts:
- Strong CPU signal: +0.20–0.25
- Memory signal: +0.20
- Network anomaly: +0.20
- Idle zombie: +0.30
- Security flags: +0.05–0.10
- Bursty workload: +0.15

The LLM does **not** influence confidence — keeping scoring fully auditable.

---

## Project Structure

```
sentnelops/
├── analyzer.py          # Main script (rule engine + LLM pipeline)
├── README.md            # This file
└── outputs/
    └── sample_outputs.json   # Results for 7 test resources
```

---

## Setup & Usage

### Requirements

```bash
pip install anthropic
```

### Environment

```bash
export ANTHROPIC_API_KEY=your_api_key_here
```

### Run

```bash
python analyzer.py
```

Results are printed to stdout. To save to a file, pass `--output`:

```bash
python analyzer.py --output outputs/sample_outputs.json
```

The `outputs/` directory is created automatically if it doesn't exist.

### Add Your Own Resources

Edit the `TEST_RESOURCES` list in `analyzer.py`:

```python
TEST_RESOURCES = [
    {
        "resource_id": "my-resource",
        "cpu_avg": 45,
        "cpu_p95": 70,
        "memory_avg": 60,
        "network_pct": 35,
        "internet_facing": False,
        "identity_attached": True,
    }
]
```

Or call the analyzer programmatically:

```python
from analyzer import InfrastructureAnalyzer

analyzer = InfrastructureAnalyzer()
result = analyzer.analyze({
    "resource_id": "i-custom",
    "cpu_avg": 3,
    "cpu_p95": 90,
    "memory_avg": 50,
    "network_pct": 20,
    "internet_facing": True,
    "identity_attached": False,
})
print(result)
```

---

## Sample Outputs Summary

| Resource | Anomaly Type | Confidence | Key Signal |
|---|---|---|---|
| i-1 | over_provisioned | 0.90 | CPU 2%/5%, memory 70%, internet-facing |
| i-2 | under_provisioned | 0.95 | CPU 85%/98% |
| i-3 | idle_zombie | 0.97 | All metrics near zero, internet-facing + identity |
| i-4 | bursty_workload | 0.85 | CPU avg 8% but p95 92% (11.5x ratio) |
| i-5 | over_provisioned | 0.87 | CPU 4% but memory 91% — likely memory leak |
| i-6 | network_anomaly | 0.92 | Network 88%, CPU 3%, internet-facing |
| i-7 | *(none)* | 0.30 | All metrics healthy |

---

## Tradeoffs

| Decision | Tradeoff |
|---|---|
| Thresholds are hardcoded | Predictable, but won't adapt to non-standard workloads automatically |
| LLM only explains, doesn't classify | Safe and auditable, but requires an API call per resource |
| Confidence is additive | Simple and transparent, but doesn't handle signal conflicts |
| Single anomaly_type per resource | Clean output, but misses multi-type resources (e.g., simultaneously bursty AND memory-pressured) |

---

## What I Would Improve With More Time

1. **Historical baselines** — compare each resource to its own 7-day rolling average, not just absolute thresholds. "CPU at 80% is normal for this resource" is different from "CPU at 80% is new".

2. **Peer comparison** — group resources by instance type and compare each one to its peers. Anomalies relative to a peer group are more meaningful.

3. **Multi-label anomaly types** — a resource can be both `over_provisioned` and `memory_pressure` simultaneously. The output should support a list.

4. **Feedback loop** — let operators mark results as correct/incorrect, use that to tune thresholds over time.

5. **Time-series input** — currently works on snapshots. Real anomaly detection needs trends: is memory_avg trending up over the last 24 hours?

6. **Isolation Forest as a parallel signal** — run unsupervised ML alongside rules; flag when the two disagree as a "needs review" case.

7. **Cost estimation** — attach estimated monthly savings to each `over_provisioned` or `idle_zombie` finding.

8. **Streaming output** — for large fleets, stream results rather than batching.

---

## Bonus: Approach Comparison

| | Rule-Based | ML (Isolation Forest) | LLM Only | **Hybrid (this solution)** |
|---|---|---|---|---|
| **Explainability** | Partial | Low | High | **High** |
| **Consistency** | High | Medium | Low | **High** |
| **Training data needed** | No | Yes | No | **No** |
| **Handles ambiguity** | Poor | Medium | Good | **Good** |
| **Auditability** | High | Low | Medium | **High** |
| **Cost** | None | None | Per-call | **Per-call** |
| **Scales to large fleets** | Excellent | Good | Poor | **Medium** |