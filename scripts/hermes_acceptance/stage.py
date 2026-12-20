"""Stage an offline, disposable acceptance build from clean source and local distributions."""

import argparse
import importlib.metadata
import json
import shutil
import subprocess
from pathlib import Path


def copy_installed(root, target):
    """Include installed distribution files only. Exclude editable links, local URLs and caches."""
    versions = {}
    root = root.resolve()
    for package in importlib.metadata.distributions(path=[str(root)]):
        name = package.metadata["Name"]
        if name.lower() in {"pip", "ruff", "mypy", "setuptools", "wheel"}:
            continue
        versions[name] = package.version
        for item in package.files or ():
            path = root / item
            if (
                item.is_absolute()
                or ".." in item.parts
                or "tests" in item.parts
                or path.name.startswith("test_")
                or "__pycache__" in item.parts
                or path.is_symlink()
                or (path.suffix in {".pth", ".pyc", ".key", ".pem", ".env"} and str(item) != "certifi/cacert.pem")
                or path.name in {"direct_url.json", "RECORD", "INSTALLER"}
                or not path.is_file()
                or not path.resolve().is_relative_to(root)
            ):
                continue
            dst = target / item
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dst)
    (target.parent / "packages.json").write_text(json.dumps(versions, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", choices=["engine", "agents", "api", "gateway"])
    parser.add_argument("source", type=Path)
    parser.add_argument("site", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--compat", type=Path, help="directory with psutil, ruamel and snowballstemmer")
    args = parser.parse_args()
    role, src, out = args.component, args.source.resolve(), args.out.resolve()
    if out.is_relative_to(src):
        raise SystemExit("use a new temporary directory outside source")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    copy_installed(args.site, out / "packages")
    if role == "engine":
        for name in ("psutil", "ruamel", "snowballstemmer"):
            shutil.copytree(
                args.compat / name,
                out / "packages" / name,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pem", "*.key", ".env*"),
            )
    base = src / "services" / role if role in {"agents", "api"} else src
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True).strip()
    roots = {"engine": ["."], "api": ["app", "migrations"], "agents": ["app", "config", "data"], "gateway": ["backend/app", "profiles"]}
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no", "--", *roots[role]], cwd=base):
        raise SystemExit("commit or isolate tracked changes before staging")
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", *roots[role]], cwd=base).decode().split("\0")
    for value in filter(None, paths):
        path = base / value
        if role == "engine" and (
            path.suffix != ".py"
            and path.name not in {"LICENSE", "pyproject.toml"}
            and value != "hermes_cli/local_runtime/catalog.json"
            or Path(value).parts[0] in {"apps", "tests", "examples", "evals", "skills", "optional-skills"}
        ):
            continue
        if path.is_symlink() or path.name.startswith(".env") or path.suffix in {".key", ".pem", ".db", ".pyc"}:
            raise SystemExit(f"unexpected file: {value}")
        dst = out / "src" / value
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dst)
    work = "/app/backend" if role == "gateway" else "/app"
    base_image = "public.ecr.aws/docker/library/python:3.11-slim" if role in {"engine", "agents"} else "python:3.12-slim"
    (out / "Dockerfile").write_text(f"""FROM {base_image}
LABEL org.opencontainers.image.revision="{revision}" org.soorin.acceptance="disposable-{role}"
COPY --chown=10001:10001 packages/ /opt/test-packages/
COPY packages.json /opt/test-packages.json
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTHONPATH=/opt/test-packages HOME=/tmp
COPY src/ /app/
WORKDIR {work}
USER 10001:10001
RUN ["python", "-c", "import ssl, certifi; ssl.create_default_context(cafile=certifi.where())"]
""")


if __name__ == "__main__":
    main()
