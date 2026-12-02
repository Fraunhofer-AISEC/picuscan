# SPDX-FileCopyrightText: 2026 AISEC Code Audit Team
#
# SPDX-License-Identifier: Apache-2.0

"""This package holds the transform definitions. A transform is just a
function (or some other callable object) that accepts a SARIF log and an
instance of `Options`."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import typing as t
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from itertools import groupby
from os import fspath
from os.path import abspath, normpath
from pathlib import Path
from urllib.parse import urlparse

import attr

from picuscan.analyzer.cwe import mapping as cwe_mapping
from picuscan.analyzer.options import Options
from picuscan.sarif.models import (
    ArtifactLocation,
    ExternalPropertyFileReference,
    ExternalPropertyFileReferences,
    Log,
    ReportingDescriptor,
    ReportingDescriptorReference,
    Result,
    Run,
)
from picuscan.sarif.visitor import Visitor
from picuscan.typing import StrPath

from ._mark_open import mark_open
from ._rank import centuple_rank
from ._results import update_results, update_results_with_json
from ._split_informational import split_informational

__all__ = (
    "Transform",
    "centuple_rank",
    "declare_uri_base_ids",
    "down_rate_failed_sources",
    "filter_excludes",
    "fingerprint",
    "inject_cwe_mappings",
    "inject_cwe_taxonomy",
    "inject_guid",
    "mark_open",
    "normalize_locations",
    "split_informational",
    "truncate_stacks",
    "update_results",
    "update_results_with_json",
)

Transform = Callable[[Log, Options], Log]

CWE_44 = "https://raw.githubusercontent.com/sarif-standard/taxonomies/main/CWE_v4.4.sarif"


def _lexical_path(path: StrPath) -> Path:
    """Anchor `path` at the current working directory.

    This deliberately uses `abspath` instead of `Path.resolve`: symlink
    resolution would rewrite URIs to path spellings that may not match
    the ones recorded by the analysis tools."""
    return Path(abspath(path))  # noqa: PTH100


class declare_uri_base_ids(Visitor[Options]):
    """Declare the `BASE_DIR` base in `run.originalUriBaseIds`.

    Every location with `uriBaseId="BASE_DIR"` — i.e. every base-relative
    location written by picuscan — must reference a base declared in its
    run, otherwise the reference dangles and consumers cannot resolve
    the URI.

    Tools that relativize their paths themselves (e.g. Cppcheck, via
    `--relative-paths`) and therefore do not use `normalize_locations`
    should use this transform instead. Base IDs declared by the tool
    itself are preserved. The declared URI is anchored at the current
    working directory and does not resolve symbolic links."""

    def visit_Run(self, node: Run, opts: Options) -> Run:
        if not opts.base:
            return node
        declared = ArtifactLocation(uri=fspath(_lexical_path(opts.base)))
        if node.originalUriBaseIds.get("BASE_DIR") == declared:
            return node
        base_ids = dict(node.originalUriBaseIds)
        base_ids["BASE_DIR"] = declared
        return attr.evolve(node, originalUriBaseIds=base_ids)


@dataclass
class normalize_locations(Visitor[Options]):
    """Relativize artifact locations onto `-b/--base`.

    Analysis tools emit source paths either as absolute paths or as bare
    relative paths. Since the tools are spawned without an explicit
    working directory, bare relative URIs are relative to the working
    directory of the picuscan process, so they can be resolved lexically.
    Afterwards, locations under the base directory are emitted relative
    to it with `uriBaseId="BASE_DIR"`, locations outside the base are
    emitted as plain absolute paths without a `uriBaseId` (SARIF 2.1.0,
    §3.4.4), and `BASE_DIR` is declared in the run's
    `originalUriBaseIds`.

    Locations that reference a `uriBaseId` declared by the tool itself
    are left untouched: picuscan does not resolve foreign base IDs yet."""

    def visit_ArtifactLocation(self, node: ArtifactLocation, opts: Options) -> ArtifactLocation:
        if not node.uri:
            return node
        parsed = urlparse(node.uri)
        if parsed.scheme and parsed.scheme != "file":
            return node
        if parsed.netloc and parsed.netloc != "localhost":
            return node
        path = Path(parsed.path)
        absolute = path.is_absolute()
        if absolute:
            path = Path(normpath(parsed.path))
        elif node.uriBaseId:
            # Relative to a base declared by the tool itself.
            if opts.base:
                return node
            raise NotImplementedError("We don't resolve artifact locations by base ID yet.")
        else:
            path = _lexical_path(parsed.path)
        if opts.base:
            base_dir = _lexical_path(opts.base)
            if base_dir not in path.parents:
                # Outside the base directory: keep the absolute path, but
                # never with a dangling uriBaseId (SARIF 2.1.0, §3.4.4).
                if node.uriBaseId is None and node.uri == fspath(path):
                    return node
                return attr.evolve(node, uri=fspath(path), uriBaseId=None)
            return attr.evolve(node, uri=fspath(path.relative_to(base_dir)), uriBaseId="BASE_DIR")
        if absolute:
            return node
        return attr.evolve(node, uri=fspath(path))

    def visit_Run(self, node: Run, opts: Options) -> Run:
        run = self.generic_visit(node, opts)
        return declare_uri_base_ids()(run, opts)


@dataclass
class inject_cwe_mappings(Visitor[Options]):
    tool: str | None = None

    TAXONOMY = ExternalPropertyFileReference(location=ArtifactLocation(uri=CWE_44))

    def visit_Run(self, node: Run, opts: Options) -> Run:
        self.tool = node.tool.driver.name.lower()
        if self.tool not in cwe_mapping:
            return node
        run = self.generic_visit(node, opts)
        if run is node:
            return node
        references = run.externalPropertyFileReferences or ExternalPropertyFileReferences()
        taxonomies = (self.TAXONOMY, *references.taxonomies)
        references = attr.evolve(references, taxonomies=taxonomies)
        return attr.evolve(run, externalPropertyFileReferences=references)

    def visit_Result(self, node: Result, opts: Options) -> Result:
        if self.tool is None:
            return node
        if self.tool not in cwe_mapping:
            return node
        if node.ruleId is None:
            return node
        for rule in cwe_mapping[self.tool]:
            if fnmatch.fnmatch(node.ruleId, rule):
                cwe = cwe_mapping[self.tool][rule]
                taxa = (ReportingDescriptorReference(id=cwe),)
                return attr.evolve(node, taxa=taxa)
        return node


@dataclass
class inject_cwe_taxonomy(Visitor[Options]):
    TAXONOMY = ExternalPropertyFileReference(location=ArtifactLocation(uri=CWE_44))

    def visit_Run(self, node: Run, opts: Options) -> Run:
        references = node.externalPropertyFileReferences or ExternalPropertyFileReferences()
        taxonomies = (self.TAXONOMY, *references.taxonomies)
        references = attr.evolve(references, taxonomies=taxonomies)
        return attr.evolve(node, externalPropertyFileReferences=references)


@dataclass
class truncate_stacks(Visitor[Options]):
    max: int

    def visit_Result(self, node: Result, opts: Options) -> Result:
        if self.max < 0:
            return node
        if len(node.stacks) <= self.max:
            return node
        return attr.evolve(node, stacks=node.stacks[0 : self.max])


class filter_excludes(Visitor[Options]):
    def visit_Run(self, node: Run, opts: Options) -> Run:
        if not opts.exclude:
            return node
        if not node.results:
            return node
        remove: list[Result] = []
        for result in node.results:
            if self.__should_remove(result, opts.exclude):
                remove.append(result)
        if not remove:
            return node
        results = node.results.difference(remove)
        return attr.evolve(node, results=results)

    def __should_remove(self, result: Result, exclude: Sequence[str]) -> bool:
        if not result.locations:
            return False
        for location in result.locations:
            pl = location.physicalLocation
            if pl is None or pl.artifactLocation is None or pl.artifactLocation.uri is None:
                return False
            path = Path(pl.artifactLocation.uri)
            if any(path.match(pat) for pat in exclude):
                return True
        return False


@dataclass
class _FingerprintVisitor(Visitor[Options]):
    current_rules: dict[str, Sequence[ReportingDescriptor]] = field(default_factory=dict, init=True)

    def visit_Run(self, node: Run, opts: Options) -> Run:
        self.current_rules.clear()
        rules = sorted(node.tool.driver.rules, key=lambda r: r.id)
        for k, group in groupby(rules, key=lambda r: r.id):
            self.current_rules[k] = tuple(group)
        return self.generic_visit(node, opts)

    def visit_Result(self, node: Result, opts: Options) -> Result:
        tags = {ref.id.casefold() for ref in node.taxa if ref.id}
        if node.ruleId is not None:
            try:
                rules = self.current_rules[node.ruleId]
                for rule in rules:
                    tags.update(rel.target.id.casefold() for rel in rule.relationships if rel.target.id)
            except KeyError:
                pass
        cwes = sorted(s for s in tags if s.startswith("cwe-"))

        if not cwes:
            return node

        sha = hashlib.sha1()
        for cwe in cwes:
            sha.update(cwe.encode())

        try:
            location = node.locations[0]
            if physical := location.physicalLocation:
                if artifact := physical.artifactLocation:
                    if artifact.uri:
                        uri = Path(artifact.uri)
                        sha.update(uri.name.encode())
                if region := physical.region:
                    if region.startLine:
                        sha.update(region.startLine.to_bytes(64, "big"))
        except IndexError:
            pass
        except OverflowError:
            pass

        fingerprints = dict(node.fingerprints)
        fingerprints["wpResultHash/v1"] = sha.hexdigest()

        return attr.evolve(node, fingerprints=fingerprints)


def fingerprint() -> _FingerprintVisitor:
    return _FingerprintVisitor()


@dataclass
class _GuidVisitor(Visitor[Options]):
    tool_name: str = field(default="", init=False)

    def visit_Run(self, node: Run, opts: Options) -> Run:
        self.tool_name = node.tool.driver.name
        return self.generic_visit(node, opts)

    def visit_Result(self, node: Result, opts: Options) -> Result:
        if node.guid is not None:
            return node

        location_parts: dict[str, t.Any] = {}
        try:
            loc = node.locations[0]
            if physical := loc.physicalLocation:
                if artifact := physical.artifactLocation:
                    if artifact.uri:
                        location_parts["uri"] = artifact.uri
                if region := physical.region:
                    if region.startLine is not None:
                        location_parts["startLine"] = region.startLine
                    if region.startColumn is not None:
                        location_parts["startColumn"] = region.startColumn
        except IndexError:
            pass

        identity = json.dumps(
            {
                "tool": self.tool_name,
                "ruleId": node.ruleId,
                "message": node.message.text if node.message else None,
                "fingerprint": node.fingerprints.get("wpResultHash/v1"),
                "location": location_parts,
                "codeFlows": [attr.asdict(cf) for cf in node.codeFlows] if node.codeFlows else None,
                "stacks": [attr.asdict(s) for s in node.stacks] if node.stacks else None,
            },
            sort_keys=True,
        )

        return attr.evolve(node, guid=str(uuid.uuid5(uuid.NAMESPACE_URL, identity)))


def inject_guid() -> _GuidVisitor:
    return _GuidVisitor()


@dataclass
class down_rate_failed_sources(Visitor[Options]):
    failed_sources: set[str] = field(default_factory=set, init=True)

    def visit_Result(self, node: Result, opts: Options) -> Result:
        for location in node.locations:
            if not location.physicalLocation:
                continue
            if not location.physicalLocation.artifactLocation:
                continue
            if not location.physicalLocation.artifactLocation.uri:
                continue
            uri = location.physicalLocation.artifactLocation.uri
            # some tools report the failed source files as relative and some as absolut path
            # artifactLocation should be always absolut path
            if any(uri.endswith(x) for x in self.failed_sources):
                return attr.evolve(node, rank=10)
        return node
