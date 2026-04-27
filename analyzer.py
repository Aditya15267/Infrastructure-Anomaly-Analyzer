"""
SentnelOps Infrastructure Anomaly Analyzer
=========================================
Approach: Hybrid Rule Engine + Optional LLM Reasoning (Claude)

- Rule engine runs fully standalone (no API key needed).
- LLM layer enriches output with nuanced explanations when ANTHROPIC_API_KEY is set.
- Without an API key, reason/suggested_action are produced by the rule engine itself.

Usage:
    python analyzer.py                          # runs on built-in test dataset
    python analyzer.py --input resources.json   # runs on your JSON file
    python analyzer.py --output results.json    # saves output to file
    python analyzer.py --no-llm                 # skip LLM, rule-based only
    export ANTHROPIC_API_KEY=sk-...             # enable LLM enrichment
"""

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────────────────────
# Data Model
# ─────────────────────────────────────────────────────────────

@dataclass
class Resource:
    resource_id: str
    cpu_avg: float
    cpu_p95: float
    memory_avg: float
    network_pct: float
    internet_facing: bool
    identity_attached: bool


@dataclass
class RuleSignal:
    anomaly_type: Optional[str]
    is_anomalous: bool
    flags: list[str] = field(default_factory=list)
    security_flags: list[str] = field(default_factory=list)
    confidence: float = 0.5
    rule_reason: str = ""
    rule_action: str = ""


# ─────────────────────────────────────────────────────────────
# Rule Engine
# ─────────────────────────────────────────────────────────────

class RuleEngine:
    """
    Deterministic signal engine based on cloud infrastructure best practices.

    Thresholds are intentionally explicit so they can be reviewed and tuned.
    Each triggered rule adds a confidence boost, producing a final score
    that reflects how many independent signals corroborate the anomaly.
    """

    CPU_LOW_AVG  = 10    # % -- below this avg -> consistently under-used
    CPU_LOW_P95  = 20    # % -- below this p95 -> not even spiky
    CPU_HIGH_AVG = 80    # % -- above this avg -> saturated
    CPU_HIGH_P95 = 95    # % -- above this p95 -> critical peaks
    MEM_HIGH     = 85    # % -- above this -> OOM risk
    MEM_LOW      = 15    # % -- below this (with high CPU) -> imbalanced
    NET_HIGH     = 70    # % -- above this -> heavy traffic
    NET_LOW      = 5     # % -- below this (with high CPU) -> unusual
    BURST_RATIO  = 4.0   # p95/avg -- above this -> bursty/spiky workload
    ZOMBIE_CPU   = 3     # % -- below this (with other low metrics) -> zombie
    ZOMBIE_MEM   = 20    # %
    ZOMBIE_NET   = 5     # %

    def analyze(self, r: Resource) -> RuleSignal:
        flags          = []
        security_flags = []
        anomaly_types  = []
        boosts         = []

        burst_ratio = (r.cpu_p95 / r.cpu_avg) if r.cpu_avg > 0 else 0

        # -- Network anomaly (evaluated first: high net + near-zero CPU is more
        #    specific than over_provisioned and requires a different action) ----
        if r.network_pct > self.NET_HIGH and r.cpu_avg < self.CPU_LOW_AVG:
            anomaly_types.append("network_anomaly")
            flags.append(
                f"network_pct={r.network_pct}% very high while cpu_avg={r.cpu_avg}% "
                "is near-zero -- decoupled pattern, possible exfiltration"
            )
            boosts.append(0.20)

        # -- Idle / Zombie -----------------------------------------------
        elif (r.cpu_avg <= self.ZOMBIE_CPU
                and r.memory_avg <= self.ZOMBIE_MEM
                and r.network_pct <= self.ZOMBIE_NET):
            anomaly_types.append("idle_zombie")
            flags.append(
                f"All metrics near-zero: cpu_avg={r.cpu_avg}%, "
                f"memory_avg={r.memory_avg}%, network_pct={r.network_pct}% -- "
                "resource appears unused"
            )
            boosts.append(0.35)

        # -- CPU: Over-provisioned ----------------------------------------
        elif r.cpu_avg < self.CPU_LOW_AVG and r.cpu_p95 < self.CPU_LOW_P95:
            anomaly_types.append("over_provisioned")
            flags.append(
                f"cpu_avg={r.cpu_avg}%, cpu_p95={r.cpu_p95}% -- "
                "compute capacity far exceeds workload demand"
            )
            boosts.append(0.20)

        # -- CPU: Under-provisioned / saturated ---------------------------
        elif r.cpu_avg > self.CPU_HIGH_AVG or r.cpu_p95 > self.CPU_HIGH_P95:
            anomaly_types.append("under_provisioned")
            flags.append(
                f"cpu_avg={r.cpu_avg}%, cpu_p95={r.cpu_p95}% -- "
                "CPU is severely saturated"
            )
            boosts.append(0.25)

        # -- CPU: Bursty workload -----------------------------------------
        elif burst_ratio > self.BURST_RATIO:
            anomaly_types.append("bursty_workload")
            flags.append(
                f"cpu_p95/cpu_avg ratio = {burst_ratio:.1f}x "
                f"(avg={r.cpu_avg}%, p95={r.cpu_p95}%) -- "
                "load is highly erratic and event-driven"
            )
            boosts.append(0.15)

        # -- Memory -------------------------------------------------------
        if r.memory_avg > self.MEM_HIGH:
            if "under_provisioned" not in anomaly_types:
                anomaly_types.append("memory_pressure")
            flags.append(
                f"memory_avg={r.memory_avg}% is critically high -- OOM risk"
            )
            boosts.append(0.20)
        elif r.memory_avg < self.MEM_LOW and r.cpu_avg > self.CPU_HIGH_AVG:
            flags.append(
                f"memory_avg={r.memory_avg}% very low despite cpu_avg={r.cpu_avg}% -- "
                "check for runaway process"
            )
            boosts.append(0.10)

        # -- Residual network check (low net with high CPU) ----------------
        if r.network_pct < self.NET_LOW and r.cpu_avg > self.CPU_HIGH_AVG:
            flags.append(
                f"cpu_avg={r.cpu_avg}% high but network_pct={r.network_pct}% minimal -- "
                "isolated compute spike; check for runaway process"
            )
            boosts.append(0.10)

        # -- Security -----------------------------------------------------
        if r.internet_facing and r.identity_attached:
            security_flags.append(
                "internet_facing=true + identity_attached=true: high blast radius if compromised -- "
                "review IAM permissions, enforce least-privilege"
            )
            boosts.append(0.05)

        if r.internet_facing and r.network_pct > self.NET_HIGH:
            security_flags.append(
                f"internet_facing resource with network_pct={r.network_pct}% -- "
                "verify traffic is expected and restrict exposed ports"
            )
            boosts.append(0.05)

        if r.internet_facing and "network_anomaly" in anomaly_types:
            security_flags.append(
                "internet_facing + network_anomaly: treat as potentially compromised -- "
                "inspect flow logs immediately"
            )
            boosts.append(0.10)

        if r.identity_attached and ("idle_zombie" in anomaly_types or "network_anomaly" in anomaly_types):
            security_flags.append(
                "identity_attached on an anomalous resource -- "
                "audit recent API calls; credential abuse risk"
            )
            boosts.append(0.05)

        # -- Confidence ---------------------------------------------------
        is_anomalous  = len(anomaly_types) > 0
        base          = 0.50 if is_anomalous else 0.30
        confidence    = round(min(base + sum(boosts), 0.97), 2)
        primary_type  = anomaly_types[0] if anomaly_types else None
        rule_reason, rule_action = self._fallback_text(r, primary_type, flags)

        return RuleSignal(
            anomaly_type=primary_type,
            is_anomalous=is_anomalous,
            flags=flags,
            security_flags=security_flags,
            confidence=confidence,
            rule_reason=rule_reason,
            rule_action=rule_action,
        )

    def _fallback_text(self, r: Resource, anomaly_type: Optional[str], flags: list[str]) -> tuple:
        """
        Rule-generated reason and action.
        Used when ANTHROPIC_API_KEY is absent.
        Less nuanced than the LLM output but correct and actionable.
        """
        if not anomaly_type:
            return (
                "All metrics are within normal operational ranges. No anomaly detected.",
                "No action required. Continue routine monitoring."
            )

        templates = {
            "idle_zombie": (
                f"Resource appears completely idle: cpu_avg={r.cpu_avg}%, "
                f"memory_avg={r.memory_avg}%, network_pct={r.network_pct}%. "
                "No active workload detected.",
                "Verify the resource has no active purpose; if confirmed unused, "
                "terminate it to eliminate cost and reduce attack surface."
            ),
            "over_provisioned": (
                f"CPU utilization is very low (avg={r.cpu_avg}%, p95={r.cpu_p95}%), "
                "indicating the instance is sized far beyond what the workload requires.",
                "Downsize to a smaller instance type or migrate workload to "
                "a serverless or container-based model."
            ),
            "under_provisioned": (
                f"CPU is severely saturated (avg={r.cpu_avg}%, p95={r.cpu_p95}%). "
                "The instance cannot comfortably handle its current workload.",
                "Scale up to a larger instance type or distribute load across multiple "
                "instances with an auto-scaling group and load balancer."
            ),
            "bursty_workload": (
                f"CPU spikes heavily at peak (p95={r.cpu_p95}%) vs a low baseline "
                f"(avg={r.cpu_avg}%), indicating an erratic, event-driven workload.",
                "Migrate to an auto-scaling group or serverless compute (e.g. Lambda, Fargate) "
                "that scales to zero and handles bursts elastically."
            ),
            "memory_pressure": (
                f"Memory usage is critically high at {r.memory_avg}%, creating significant OOM risk.",
                "Investigate running processes for memory leaks; if the workload is genuinely "
                "memory-intensive, switch to a memory-optimized instance class."
            ),
            "network_anomaly": (
                f"Network traffic is high ({r.network_pct}%) while CPU is near-zero "
                f"({r.cpu_avg}%). This decoupled pattern is atypical for most workloads.",
                "Inspect VPC flow logs for unexpected destinations or volumes. "
                "Isolate the instance if traffic cannot be explained."
            ),
        }

        return templates.get(anomaly_type, (
            f"Anomaly detected ({anomaly_type}). Flags: {'; '.join(flags[:2])}.",
            "Investigate the flagged metrics and cross-reference with application logs."
        ))


# ─────────────────────────────────────────────────────────────
# LLM Reasoner (optional -- requires ANTHROPIC_API_KEY)
# ─────────────────────────────────────────────────────────────

class LLMReasoner:
    """
    Uses Claude to synthesize rule signals into a nuanced explanation.
    Only instantiated when ANTHROPIC_API_KEY is present.
    """

    def __init__(self):
        try:
            import anthropic
            self.client    = anthropic.Anthropic()
            self.available = True
        except Exception:
            self.available = False

    def reason(self, resource: Resource, signal: RuleSignal) -> dict:
        if not self.available:
            return {}

        flags_text    = "\n".join(f"- {f}" for f in signal.flags)         or "- none"
        security_text = "\n".join(f"- {f}" for f in signal.security_flags) or "- none"

        prompt = f"""You are a senior cloud infrastructure reliability engineer.

A rule-based anomaly engine analyzed a resource and produced the signals below.
Synthesize them into:
1. "reason"            -- 2-3 sentences explaining why this is (or isn't) anomalous
2. "suggested_action"  -- 1-2 sentences: specific, actionable recommendation
3. "security_note"     -- 1 sentence, or null if no security concerns

Resource metrics:
{json.dumps({
    "resource_id":       resource.resource_id,
    "cpu_avg":           resource.cpu_avg,
    "cpu_p95":           resource.cpu_p95,
    "memory_avg":        resource.memory_avg,
    "network_pct":       resource.network_pct,
    "internet_facing":   resource.internet_facing,
    "identity_attached": resource.identity_attached,
}, indent=2)}

Rule engine signals:
  anomaly_type : {signal.anomaly_type or "none"}
  is_anomalous : {signal.is_anomalous}

Detected flags:
{flags_text}

Security flags:
{security_text}

Respond ONLY with a JSON object (no markdown, no preamble):
{{"reason": "...", "suggested_action": "...", "security_note": "..." or null}}"""

        try:
            import anthropic
            response = self.client.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=400,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw.strip())
        except Exception as e:
            print(f"    [LLM warning] {e} -- falling back to rule-based text", file=sys.stderr)
            return {}


# ─────────────────────────────────────────────────────────────
# Main Analyzer Pipeline
# ─────────────────────────────────────────────────────────────

class InfrastructureAnalyzer:

    def __init__(self, use_llm: bool = True):
        self.rule_engine = RuleEngine()
        self.llm         = LLMReasoner() if use_llm else None
        self.llm_active  = use_llm and bool(self.llm and self.llm.available)

    def analyze(self, resource_data: dict) -> dict:
        resource = Resource(**resource_data)
        signal   = self.rule_engine.analyze(resource)

        llm_out  = self.llm.reason(resource, signal) if self.llm_active else {}

        security_note = (
            llm_out.get("security_note")
            or (signal.security_flags[0] if signal.security_flags else None)
        )

        return {
            "resource_id":      resource.resource_id,
            "is_anomalous":     signal.is_anomalous,
            "anomaly_type":     signal.anomaly_type,
            "reason":           llm_out.get("reason")            or signal.rule_reason,
            "suggested_action": llm_out.get("suggested_action")  or signal.rule_action,
            "confidence":       signal.confidence,
            "security_note":    security_note,
        }

    def analyze_batch(self, resources: list[dict]) -> list[dict]:
        results = []
        for r in resources:
            print(f"  -> Analyzing {r['resource_id']}...", file=sys.stderr)
            results.append(self.analyze(r))
        return results


# ─────────────────────────────────────────────────────────────
# Built-in Test Dataset
# ─────────────────────────────────────────────────────────────

TEST_RESOURCES = [
    # From assignment
    {
        "resource_id": "i-1",
        "cpu_avg": 2, "cpu_p95": 5, "memory_avg": 70, "network_pct": 10,
        "internet_facing": True, "identity_attached": True,
    },
    {
        "resource_id": "i-2",
        "cpu_avg": 85, "cpu_p95": 98, "memory_avg": 40, "network_pct": 60,
        "internet_facing": False, "identity_attached": False,
    },
    # Extended
    {
        "resource_id": "i-3",
        "cpu_avg": 1, "cpu_p95": 2, "memory_avg": 8, "network_pct": 2,
        "internet_facing": True, "identity_attached": True,
        # idle_zombie + high security risk
    },
    {
        "resource_id": "i-4",
        "cpu_avg": 8, "cpu_p95": 92, "memory_avg": 55, "network_pct": 30,
        "internet_facing": False, "identity_attached": True,
        # bursty_workload (11.5x burst ratio)
    },
    {
        "resource_id": "i-5",
        "cpu_avg": 4, "cpu_p95": 6, "memory_avg": 91, "network_pct": 15,
        "internet_facing": False, "identity_attached": False,
        # over_provisioned + memory_pressure (likely memory leak)
    },
    {
        "resource_id": "i-6",
        "cpu_avg": 3, "cpu_p95": 5, "memory_avg": 20, "network_pct": 88,
        "internet_facing": True, "identity_attached": False,
        # network_anomaly -- possible exfil
    },
    {
        "resource_id": "i-7",
        "cpu_avg": 45, "cpu_p95": 65, "memory_avg": 55, "network_pct": 40,
        "internet_facing": False, "identity_attached": False,
        # healthy -- no anomaly
    },
]


# ─────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="SentnelOps Infrastructure Anomaly Analyzer"
    )
    parser.add_argument("--input",  help="Path to JSON file with list of resources")
    parser.add_argument("--output", help="Write JSON results to this file")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable LLM enrichment (rule-based output only)")
    args = parser.parse_args()

    # Load resources
    if args.input:
        with open(args.input) as f:
            resources = json.load(f)
        print(f"Loaded {len(resources)} resources from {args.input}", file=sys.stderr)
    else:
        resources = TEST_RESOURCES
        print(f"Using built-in test dataset ({len(resources)} resources)", file=sys.stderr)

    # LLM mode
    use_llm = not args.no_llm and bool(os.environ.get("ANTHROPIC_API_KEY"))
    mode    = "ENABLED (ANTHROPIC_API_KEY found)" if use_llm else "DISABLED (set ANTHROPIC_API_KEY to enable)"
    print(f"LLM enrichment: {mode}", file=sys.stderr)
    print(file=sys.stderr)

    # Analyze
    analyzer = InfrastructureAnalyzer(use_llm=use_llm)
    results  = analyzer.analyze_batch(resources)

    # Output
    output_json = json.dumps(results, indent=2)
    print(output_json)

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w") as f:
            f.write(output_json)
        print(f"\nSaved to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()