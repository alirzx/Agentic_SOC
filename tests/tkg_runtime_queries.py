"""Export the application queries to the dependency-free PGlite rehearsal."""

import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace


def source(relative):
    return ast.parse(Path(relative).read_text())


def assignment(tree, name):
    return next(node for node in tree.body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == name for target in node.targets))


def literal(tree, marker):
    return next(node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and marker in node.value)


async def capture_coverage():
    tree = source("services/api/app/api/v1/endpoints/tkg_knowledge.py")
    node = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "_coverage")
    captured = {}

    async def ignore_owner(*args):
        return None

    async def execute(statement, parameters):
        captured[kind] = statement.replace(":tenant", "$1").replace(":id", "$2")
        return SimpleNamespace(mappings=lambda: SimpleNamespace(one=dict))

    namespace = dict(Resource=str, _permit=lambda *args: None, _require_owner=ignore_owner, text=str,
                     Coverage=SimpleNamespace(model_validate=dict))
    selected = ast.Module(body=[assignment(tree, "_MEMBERS"), node], type_ignores=[])
    exec(compile(selected, "<coverage test queries>", "exec"), namespace)
    for kind in ("case", "alert"):
        await namespace["_coverage"](SimpleNamespace(execute=execute), SimpleNamespace(tenant_id="test"), kind, "test")
    return captured


async def main():
    queries = await capture_coverage()
    recon = source("services/agents/app/integrations/tkg/recon.py")
    tools = source("services/agents/app/integrations/tkg/tools.py")
    reconcile = source("services/api/app/services/tkg/reconcile.py")
    claim = ast.literal_eval(assignment(reconcile, "CLAIM").value)
    queries.update(
        case_seeds=ast.literal_eval(assignment(recon, "CASE_SEEDS").value),
        case_revisions=literal(recon, "SELECT binding_id,state FROM tkg_case_delivery_coverage"),
        case_root=literal(tools, "SELECT state='complete_bound_revision' FROM tkg_case_delivery_coverage"),
        reconcile=claim.replace("tkg_alert_deliveries", "tkg_knowledge_deliveries").rstrip() + ",d.record_kind",
    )
    print(json.dumps(queries))


if __name__ == "__main__":
    asyncio.run(main())
