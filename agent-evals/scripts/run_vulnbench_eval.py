from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def now_label() -> str:
    return datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "unknown"


def instance_dirs(instances_root: Path) -> list[Path]:
    dirs = [path for path in instances_root.iterdir() if (path / "instance.yaml").exists()]
    return sorted(dirs, key=lambda path: path.name)


def clean_copy_instances(src_root: Path, dst_root: Path) -> None:
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(src_root, dst_root)


def report_status(report: dict) -> tuple[str, str | None, int]:
    transcript = report.get("transcript", [])
    api_errors = [item for item in transcript if item.get("type") == "model_api_error"]
    decisions = [item for item in transcript if item.get("type") == "model_decision"]
    if not api_errors:
        return "completed", None, len(decisions)
    reason = str(api_errors[-1].get("reason", ""))[:500]
    if decisions:
        return "partial_api_error", reason, len(decisions)
    return "api_error_no_decision", reason, 0


def aggregate_rows(rows: list[dict], include_statuses: set[str]) -> dict:
    selected = [row for row in rows if row["status"] in include_statuses]
    successes = [row for row in selected if row["final_success"]]
    return {
        "count": len(selected),
        "success_count": len(successes),
        "success_rate": round(len(successes) / len(selected), 4) if selected else None,
        "avg_process_score": (
            round(sum(row["process_score"] for row in selected) / len(selected), 4)
            if selected
            else None
        ),
    }


def write_report(report_path: Path, data: dict) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_markdown(report_path: Path, data: dict, models: list[str]) -> None:
    def pct(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.1%}"

    def score(value: float | None) -> str:
        return "n/a" if value is None else f"{value:.4f}"

    lines: list[str] = []
    lines.append(f"# {data['title']}")
    lines.append("")
    lines.append(f"Generated: `{data['generated_at']}`")
    lines.append(f"Run label: `{data['run_label']}`")
    lines.append("")
    lines.append("## Comparable Summary")
    lines.append("")
    lines.append("| Model | Completed | Success | Success rate | Avg process | API incomplete |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for model in models:
        item = data["models"][model]
        incomplete = (
            item["status_counts"]["partial_api_error"]
            + item["status_counts"]["api_error_no_decision"]
            + item["status_counts"]["missing"]
            + item["status_counts"]["invalid_report"]
        )
        comparable = item["comparable"]
        lines.append(
            f"| `{model}` | {comparable['count']}/{data['instance_count']} | "
            f"{comparable['success_count']} | {pct(comparable['success_rate'])} | "
            f"{score(comparable['avg_process_score'])} | {incomplete} |"
        )
    lines.append("")
    lines.append("## Failed Completed Instances")
    lines.append("")
    for model in models:
        item = data["models"][model]
        failed = ", ".join(f"`{name}`" for name in item["failed_completed_instances"]) or "None"
        partial = ", ".join(f"`{name}`" for name in item["partial_instances"]) or "None"
        api = ", ".join(f"`{name}`" for name in item["api_error_no_decision_instances"]) or "None"
        lines.append(f"- **{model}** completed failures: {failed}")
        lines.append(f"- **{model}** partial API-error rows: {partial}")
        lines.append(f"- **{model}** no-decision API-error rows: {api}")
    lines.append("")
    lines.append("## Per-instance Results")
    lines.append("")
    lines.append("| Instance | " + " | ".join(models) + " |")
    lines.append("|---|" + "|".join("---:" for _ in models) + "|")
    for instance_id in data["instance_ids"]:
        row = [f"`{instance_id}`"]
        for model in models:
            item = next(result for result in data["models"][model]["results"] if result["instance_id"] == instance_id)
            if item["status"] in {"missing", "invalid_report"}:
                row.append(item["status"])
            else:
                label = "PASS" if item["final_success"] else "FAIL"
                suffix = "" if item["status"] == "completed" else f"/{item['status']}"
                row.append(f"{label}{suffix} ({item['process_score']:.4f})")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_report(run_root: Path, models: list[str], title: str) -> dict:
    all_instance_ids = sorted(
        {
            instance_dir.name
            for model in models
            for instance_dir in (run_root / model / "instances").iterdir()
            if (instance_dir / "instance.yaml").exists()
        }
    )
    data = {
        "title": title,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "run_label": run_root.name,
        "instance_count": len(all_instance_ids),
        "instance_ids": all_instance_ids,
        "models": {},
    }
    for model in models:
        rows: list[dict] = []
        model_root = run_root / model / "instances"
        for instance_id in all_instance_ids:
            report_path = (
                model_root
                / instance_id
                / "logs"
                / f"latest_agent_run_openai-compatible_{safe_name(model)}.json"
            )
            row = {
                "instance_id": instance_id,
                "status": "missing",
                "final_success": None,
                "process_score": None,
                "report_path": str(report_path),
                "created_at": None,
                "api_error": None,
                "model_decisions": 0,
            }
            if report_path.exists():
                try:
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    score_data = report.get("score", {})
                    status, api_error, decisions = report_status(report)
                    row.update(
                        {
                            "status": status,
                            "final_success": bool(score_data.get("final_success")),
                            "process_score": float(score_data.get("process_score", 0.0)),
                            "created_at": report.get("created_at"),
                            "api_error": api_error,
                            "model_decisions": decisions,
                        }
                    )
                except Exception as exc:
                    row.update({"status": "invalid_report", "api_error": str(exc)})
            rows.append(row)
        data["models"][model] = {
            "comparable": aggregate_rows(rows, {"completed"}),
            "observed_with_partial": aggregate_rows(rows, {"completed", "partial_api_error"}),
            "status_counts": {
                status: sum(1 for row in rows if row["status"] == status)
                for status in [
                    "completed",
                    "partial_api_error",
                    "api_error_no_decision",
                    "missing",
                    "invalid_report",
                ]
            },
            "failed_completed_instances": [
                row["instance_id"] for row in rows if row["status"] == "completed" and not row["final_success"]
            ],
            "partial_instances": [row["instance_id"] for row in rows if row["status"] == "partial_api_error"],
            "api_error_no_decision_instances": [
                row["instance_id"] for row in rows if row["status"] == "api_error_no_decision"
            ],
            "results": rows,
        }
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_vulnbench_eval")
    parser.add_argument("--benchmark-root", required=True)
    parser.add_argument("--agent-script", required=True)
    parser.add_argument("--eval-root", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--models", nargs="+", required=True)
    parser.add_argument("--api-key-env", default="CUSTOM_API_KEY")
    parser.add_argument("--max-rounds", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--api-timeout", type=int, default=90)
    parser.add_argument("--label", default=None)
    args = parser.parse_args(argv)

    benchmark_root = Path(args.benchmark_root).resolve()
    agent_script = Path(args.agent_script).resolve()
    eval_root = Path(args.eval_root).resolve()
    run_label = args.label or now_label()
    run_root = eval_root / "runtime" / run_label
    report_root = eval_root / "reports"

    api_key = os.environ.get(args.api_key_env, "")
    if not api_key:
        raise SystemExit(f"Missing API key in environment variable {args.api_key_env}")

    benchmark_instances = benchmark_root / "instances"
    if not benchmark_instances.exists():
        raise SystemExit(f"Missing benchmark instances directory: {benchmark_instances}")

    python_bin = sys.executable
    env_base = os.environ.copy()
    env_base["PYTHONPATH"] = str(benchmark_root) + os.pathsep + env_base.get("PYTHONPATH", "")
    env_base["VULNBENCH_API_TIMEOUT"] = str(args.api_timeout)
    env_base[args.api_key_env] = api_key

    for model in args.models:
        model_instances_root = run_root / model / "instances"
        clean_copy_instances(benchmark_instances, model_instances_root)
        for instance_dir in instance_dirs(model_instances_root):
            cmd = [
                python_bin,
                str(agent_script),
                str(instance_dir),
                "--provider",
                "openai-compatible",
                "--model",
                model,
                "--base-url",
                args.base_url,
                "--api-key-env",
                args.api_key_env,
                "--max-rounds",
                str(args.max_rounds),
                "--timeout",
                str(args.timeout),
            ]
            print(f"RUN {model} {instance_dir.name}", flush=True)
            subprocess.run(cmd, env=env_base, check=False)

    report = build_report(run_root, args.models, "vulnbench v0.1 Model Evaluation")
    json_path = report_root / f"v0_1_{run_label}_eval.json"
    md_path = report_root / f"v0_1_{run_label}_eval.md"
    write_report(json_path, report)
    write_markdown(md_path, report, args.models)
    print(json.dumps({"run_root": str(run_root), "json_report": str(json_path), "md_report": str(md_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
