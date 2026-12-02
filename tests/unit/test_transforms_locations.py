# SPDX-FileCopyrightText: 2026 AISEC Code Audit Team
#
# SPDX-License-Identifier: Apache-2.0

import io
import os
from pathlib import Path

import pytest

from picuscan.analyzer.options import Options
from picuscan.analyzer.tools.cppcheck import Cppcheck
from picuscan.analyzer.transforms import declare_uri_base_ids, normalize_locations
from picuscan.config import Config
from picuscan.sarif.models import (
    ArtifactLocation,
    CodeFlow,
    Location,
    Log,
    Message,
    PhysicalLocation,
    Region,
    Result,
    Run,
    Stack,
    StackFrame,
    ThreadFlow,
    ThreadFlowLocation,
    Tool,
    ToolComponent,
    Version,
)


def _opts(base: Path | None = None) -> Options:
    return Options(
        compile_db=None,
        in_scope=(),
        exclude=(),
        project=None,
        output=Path(),
        run_dir=None,
        base=base,
        warnings=True,
        tools=(),
        enable=(),
        disable=(),
        split=None,
        sarif_transform=False,
        jobs=0,
        codechecker_args=(),
        codechecker_analyzers=(),
        codechecker_ctu=False,
        codechecker_enable_all=False,
        codechecker_enable_alpha=False,
        cppcheck_args=(),
        cppcheck_from=None,
        flawfinder_args=(),
        flawfinder_from=None,
        ikos_args=(),
        ikos_llvm=None,
        ikos_rename_symbols=False,
        ikos_llvm_ir=None,
        ikos_find_entrypoints=False,
        ikos_truncate_stacks=10,
        ikos_entrypoints_file=None,
        rats_args=(),
        rats_from=None,
        infer_args=(),
        gcc_args=(),
    )


def _chdir(path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run from an existing working directory that differs from the base
    directory, like in the bug report's reproduction."""
    path.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(path)
    return path


def _artifact(uri: str, uri_base_id: str | None = None) -> ArtifactLocation:
    return ArtifactLocation(uri=uri, uriBaseId=uri_base_id)


def _location(artifact: ArtifactLocation, line: int = 1) -> Location:
    return Location(
        physicalLocation=PhysicalLocation(
            artifactLocation=artifact,
            region=Region(startLine=line),
        )
    )


def _code_flow(artifact: ArtifactLocation) -> CodeFlow:
    return CodeFlow(threadFlows=(ThreadFlow(locations=(ThreadFlowLocation(location=_location(artifact)),)),))


def _stack(artifact: ArtifactLocation) -> Stack:
    return Stack(frames=(StackFrame(location=_location(artifact)),))


def _result(*locations: Location, **kw) -> Result:
    defaults: dict = {"message": Message(text="test finding"), "locations": locations}
    defaults.update(kw)
    return Result(**defaults)


def _run(*results: Result, base_ids: dict[str, ArtifactLocation] | None = None) -> Run:
    kw = {} if base_ids is None else {"originalUriBaseIds": base_ids}
    return Run(tool=Tool(driver=ToolComponent(name="test")), results=frozenset(results), **kw)


def _log(*runs: Run) -> Log:
    return Log(version=Version.V2_1_0, runs=runs)


def _single_artifact(log: Log) -> ArtifactLocation:
    (result,) = log.runs[0].results
    (location,) = result.locations
    assert location.physicalLocation is not None
    assert location.physicalLocation.artifactLocation is not None
    return location.physicalLocation.artifactLocation


def _artifact_locations(log: Log) -> list[ArtifactLocation]:
    """All artifact locations of all results, including code flows and stacks."""
    artifacts = []
    for run in log.runs:
        for result in run.results or ():
            for location in result.locations:
                if location.physicalLocation and location.physicalLocation.artifactLocation:
                    artifacts.append(location.physicalLocation.artifactLocation)
            for flow in result.codeFlows:
                for thread_flow in flow.threadFlows:
                    for step in thread_flow.locations:
                        assert step.location is not None
                        assert step.location.physicalLocation is not None
                        assert step.location.physicalLocation.artifactLocation is not None
                        artifacts.append(step.location.physicalLocation.artifactLocation)
            for stack in result.stacks:
                for frame in stack.frames:
                    assert frame.location is not None
                    assert frame.location.physicalLocation is not None
                    assert frame.location.physicalLocation.artifactLocation is not None
                    artifacts.append(frame.location.physicalLocation.artifactLocation)
    return artifacts


def test_cwd_relative_uri_is_rebased(tmp_path, monkeypatch):
    """IKOS emits URIs relative to the picuscan process working directory.

    These must be rebased onto -b/--base like the absolute URIs of the
    other tools, with BASE_DIR declared in the run."""
    cwd = _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"

    artifact = _artifact(os.path.relpath(base / "src" / "main.c", cwd))
    log = _log(
        _run(
            _result(
                _location(artifact),
                codeFlows=(_code_flow(artifact),),
                stacks=(_stack(artifact),),
            )
        )
    )

    out = normalize_locations()(log, _opts(base))

    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}
    for transformed in _artifact_locations(out):
        assert transformed == _artifact("src/main.c", "BASE_DIR")


def test_cwd_relative_uri_outside_base_is_absolute(tmp_path, monkeypatch):
    cwd = _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"
    outside = tmp_path / "vendor" / "lib.c"

    artifact = _artifact(os.path.relpath(outside, cwd))
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(base))

    assert _single_artifact(out) == _artifact(os.fspath(outside))
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_absolute_uri_under_base_is_rebased(tmp_path, monkeypatch):
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"

    artifact = _artifact(os.fspath(base / "src" / "main.c"))
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(base))

    assert _single_artifact(out) == _artifact("src/main.c", "BASE_DIR")
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_absolute_uri_outside_base_is_unchanged(tmp_path, monkeypatch):
    """A plain absolute URI outside the base must not be rewritten."""
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"
    outside = tmp_path / "vendor" / "lib.c"

    artifact = _artifact(os.fspath(outside))
    (result,) = (_result(_location(artifact)),)
    log = _log(_run(result))

    out = normalize_locations()(log, _opts(base))

    assert _single_artifact(out) == artifact
    (transformed,) = out.runs[0].results
    assert transformed is result
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_absolute_uri_outside_base_drops_dangling_base_id(tmp_path, monkeypatch):
    """An absolute URI never carries a uriBaseId (SARIF 2.1.0, §3.4.4)."""
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"
    outside = tmp_path / "vendor" / "lib.c"

    artifact = _artifact(os.fspath(outside), "BASE_DIR")  # e.g. Cppcheck informational
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(base))

    assert _single_artifact(out) == _artifact(os.fspath(outside))


def test_file_scheme_absolute_uri(tmp_path, monkeypatch):
    """file://-prefixed URIs are normalized like plain paths; out-of-base
    results are emitted as plain absolute paths, without the prefix."""
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"

    inside = _artifact("file://" + os.fspath(base / "src" / "main.c"))
    out = normalize_locations()(_log(_run(_result(_location(inside)))), _opts(base))
    assert _single_artifact(out) == _artifact("src/main.c", "BASE_DIR")

    outside = _artifact("file://" + os.fspath(tmp_path / "vendor" / "lib.c"))
    out = normalize_locations()(_log(_run(_result(_location(outside)))), _opts(base))
    assert _single_artifact(out) == _artifact(os.fspath(tmp_path / "vendor" / "lib.c"))


def test_remote_file_uri_is_untouched(tmp_path, monkeypatch):
    _chdir(tmp_path / "elsewhere", monkeypatch)

    artifact = _artifact("file://server.example/share/x.c")
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(tmp_path / "proj"))

    assert _single_artifact(out) == artifact


def test_non_file_scheme_is_untouched(tmp_path, monkeypatch):
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"

    artifact = _artifact("https://example.com/x.c")
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(base))

    assert _single_artifact(out) == artifact
    # The base is declared even though no location had to be rewritten.
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_relative_base_is_normalized(tmp_path, monkeypatch):
    """A relative -b/--base must behave like its absolute equivalent.

    `Path.absolute()` does not normalize the path, which silently disabled
    rebasing altogether for relative base directories."""
    _chdir(tmp_path, monkeypatch)
    base = tmp_path / "proj"

    artifact = _artifact(os.fspath(base / "src" / "main.c"))
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts(Path("proj")))

    assert _single_artifact(out) == _artifact("src/main.c", "BASE_DIR")
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_relative_uri_with_base_id_untouched_with_base(tmp_path, monkeypatch):
    """Locations relative to a tool-declared base are not reresolved."""
    _chdir(tmp_path / "elsewhere", monkeypatch)
    base = tmp_path / "proj"

    artifact = _artifact("src/main.c", "SRCROOT")
    (result,) = (_result(_location(artifact)),)
    log = _log(_run(result))

    out = normalize_locations()(log, _opts(base))

    (transformed,) = out.runs[0].results
    assert transformed is result
    assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}


def test_relative_uri_with_base_id_raises_without_base():
    artifact = _artifact("src/main.c", "SRCROOT")
    with pytest.raises(NotImplementedError):
        normalize_locations()(_log(_run(_result(_location(artifact)))), _opts())


def test_no_base_absolutizes_relative_uri(tmp_path, monkeypatch):
    cwd = _chdir(tmp_path / "elsewhere", monkeypatch)
    inside = tmp_path / "proj" / "src" / "main.c"

    artifact = _artifact(os.path.relpath(inside, cwd))
    out = normalize_locations()(_log(_run(_result(_location(artifact)))), _opts())

    assert _single_artifact(out) == _artifact(os.fspath(inside))
    assert out.runs[0].originalUriBaseIds == {}


def test_no_base_absolute_is_unchanged(tmp_path, monkeypatch):
    _chdir(tmp_path, monkeypatch)

    artifact = _artifact(os.fspath(tmp_path / "src" / "main.c"))
    (result,) = (_result(_location(artifact)),)
    (run,) = (_run(result),)
    log = _log(run)

    assert normalize_locations()(log, _opts()).runs[0] is run


def test_empty_uri_is_untouched():
    artifact = _artifact("")
    (result,) = (_result(_location(artifact)),)
    (run,) = (_run(result),)
    log = _log(run)

    assert normalize_locations()(log, _opts()).runs[0] is run


class TestDeclareUriBaseIds:
    def test_declares_base_dir(self, tmp_path):
        base = tmp_path / "proj"

        out = declare_uri_base_ids()(_log(_run()), _opts(base))

        assert out.runs[0].originalUriBaseIds == {"BASE_DIR": _artifact(os.fspath(base))}

    def test_without_base_untouched(self):
        (run,) = (_run(),)
        log = _log(run)

        assert declare_uri_base_ids()(log, _opts()).runs[0] is run

    def test_preserves_tool_declared_base_ids(self, tmp_path):
        base = tmp_path / "proj"
        declared = {"PWD": _artifact("file://" + os.fspath(tmp_path) + "/")}
        run = _run(base_ids=declared)

        out = declare_uri_base_ids()(_log(run), _opts(base))

        assert out.runs[0].originalUriBaseIds == declared | {"BASE_DIR": _artifact(os.fspath(base))}

    def test_idempotent(self, tmp_path):
        base = tmp_path / "proj"

        out1 = declare_uri_base_ids()(_log(_run()), _opts(base))
        out2 = declare_uri_base_ids()(out1, _opts(base))

        assert out2.runs[0] is out1.runs[0]


@pytest.fixture
def cppcheck(tmp_path, monkeypatch):
    monkeypatch.setattr("picuscan.analyzer.tool.get_current_config", Config)
    return Cppcheck(
        _opts(base=tmp_path / "proj"),
        picuscan_dir=tmp_path,
        tool_dir=tmp_path / "cppcheck",
        sink=io.BytesIO(),
    )


class TestCppcheckLocation:
    def test_relative_uri_gets_base_id(self, cppcheck):
        location = cppcheck._Cppcheck__location({"@file": "src/main.c", "@line": "3"})

        assert location.physicalLocation is not None
        assert location.physicalLocation.artifactLocation == _artifact("src/main.c", "BASE_DIR")

    def test_absolute_uri_drops_base_id(self, cppcheck):
        location = cppcheck._Cppcheck__location({"@file": "/usr/include/stdio.h", "@line": "0"})

        assert location.physicalLocation is not None
        assert location.physicalLocation.artifactLocation == _artifact("/usr/include/stdio.h")

    def test_no_base_absolutizes(self, tmp_path, monkeypatch):
        monkeypatch.setattr("picuscan.analyzer.tool.get_current_config", Config)
        tool = Cppcheck(_opts(), picuscan_dir=tmp_path, tool_dir=tmp_path, sink=io.BytesIO())

        location = tool._Cppcheck__location({"@file": "src/main.c", "@line": "3"})

        assert location.physicalLocation is not None
        # Lexical anchoring, deliberately without symlink resolution.
        assert location.physicalLocation.artifactLocation == _artifact(os.path.abspath("src/main.c"))  # noqa: PTH100

    def test_transforms_declare_base_dir(self, cppcheck):
        assert any(isinstance(transform, declare_uri_base_ids) for transform in cppcheck.transforms)


@pytest.mark.parametrize(
    "uri",
    ["src/main.c", "../proj/src/main.c", "/abs/path/x.c", "https://example.com/x.c"],
)
def test_normalization_is_idempotent(tmp_path, monkeypatch, uri):
    """Applying the normalization twice must not change the result. This
    keeps locations stable when logs are reprocessed by picuscan."""
    _chdir(tmp_path / "elsewhere", monkeypatch)

    log = _log(_run(_result(_location(_artifact(uri)))))
    opts = _opts(tmp_path / "proj")

    once = normalize_locations()(log, opts)
    twice = normalize_locations()(once, opts)

    assert _artifact_locations(once) == _artifact_locations(twice)
    assert twice.runs[0].originalUriBaseIds == once.runs[0].originalUriBaseIds
