"""Synthetic projection and canonical normalization only."""
import argparse
from datetime import UTC, datetime, timedelta
from pathlib import Path
import json
from statistics import median, quantiles
import sys
from time import perf_counter_ns
from uuid import UUID

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tkg-checkout", required=True, type=Path)
    args = parser.parse_args()
    checkout = args.tkg_checkout.resolve()
    if not (checkout / "soorin/ops/http_adapter.py").is_file():
        parser.error("expected an adjacent TKG source checkout")
    sys.path.insert(0, str(checkout))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services/api"))
    from soorin.ops.http_adapter import normalize
    from app.services.tkg.binding import Binding
    from app.services.tkg.projection import freeze

    workspace, binding_id, connector, kb, source = [UUID(int=10001 + i) for i in range(5)]
    binding = Binding(binding_id, workspace, "fixture", kb, source, "synthetic", "splunk", "wave", connector)
    scope = {"tenant_id": "synthetic", "source_system": "splunk", "source_instance": "wave"}
    seen = set()
    results = []
    offset = 0
    for size in (10, 100, 500, 1000, 5000):
        project_times, normalize_times = [], []
        for i in range(offset + 1, offset + size + 1):
            identity = str(UUID(int=i))
            when = (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=i)).isoformat()
            host = f"sensor-{i % 12}.example"
            snapshot = {
                "id": identity, "connector_id": str(connector), "connector_type": "splunk",
                "title": "Synthetic reviewed alert", "producer_projection_version": 3,
                "raw_event": {"raw_event": {"event_time": when, "src_ip": f"192.0.2.{i % 253 + 1}",
                                            "observed_host": host, "dest_ip": "198.51.100.9",
                                            "source_event_id": f"synthetic-{i}"}},
                "llm_payload": {"event_time": when, "alert_fields": {"dest_nt_host": "target.example"}},
            }
            start = perf_counter_ns()
            wire = json.loads(freeze(snapshot, binding))
            now = perf_counter_ns()
            result = normalize({**wire, **scope})["canonical_event"]
            end = perf_counter_ns()
            assert result["source_record_id"] == identity and result["tenant_id"] == scope["tenant_id"]
            assert result["event_id"] not in seen
            assert result["content_checksum_version"] == "soorin.source-content.sha256.v3"
            assert wire["record"]["host"] == host and wire["record"]["dst_host"] == "target.example"
            seen.add(result["event_id"])
            project_times.append((now - start) / 1e6)
            normalize_times.append((end - now) / 1e6)
        offset += size
        def stats(values):
            return {"p50_ms": round(median(values), 3), "p95_ms": round(quantiles(values, n=100)[94], 3)}
        results.append({"wave": size, "processed": size, "projection": stats(project_times), "normalization": stats(normalize_times)})
    assert len(seen) == offset
    print(json.dumps({"fixture": "synthetic", "scope": "in-process projection and normalization, one worker", "total": offset, "waves": results}, indent=2))


if __name__ == "__main__":
    main()
